#define _POSIX_C_SOURCE 200809L

#include "session_key_mgr.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define SKM_ENTRY_FREE 0u
#define SKM_ENTRY_ACTIVE 1u

typedef struct skm_session_entry {
    skm_session_id_t id;
    uint32_t generation;
    uint32_t state;
    uint32_t key_count;
    uint32_t reserved;
} skm_session_entry_t;

typedef struct skm_key_entry {
    skm_key_handle_t handle;
    skm_session_id_t session_id;
    uint64_t hardware_handle;
    void *context;
    uint64_t serial;
    uint32_t generation;
    uint32_t state;
    uint32_t flags;
} skm_key_entry_t;

struct skm_manager {
    pthread_mutex_t lock;
    uint32_t max_sessions;
    uint32_t max_keys;
    skm_key_cleanup_fn key_cleanup;
    void *cleanup_user_data;
    skm_session_entry_t *sessions;
    skm_key_entry_t *keys;
    uint32_t *session_free_stack;
    uint32_t *key_free_stack;
    uint32_t session_free_top;
    uint32_t key_free_top;
    uint64_t key_serial;
    skm_statistics_t stats;
};

static uint64_t skm_encode_handle(uint32_t slot, uint32_t generation)
{
    return ((uint64_t)generation << SKM_HANDLE_SLOT_BITS) |
           (uint64_t)(slot + 1u);
}

/*
 * Decode a handle without touching the table.  The low 32 bits are the
 * one-based slot number; the high 32 bits are the slot incarnation.
 */
static int skm_decode_handle(uint64_t handle, uint32_t capacity,
                             uint32_t *slot_out, uint32_t *generation_out)
{
    uint64_t encoded_slot;

    if (handle == 0u)
        return 0;

    encoded_slot = handle & SKM_HANDLE_SLOT_MASK;
    if (encoded_slot == 0u || encoded_slot > (uint64_t)capacity)
        return 0;

    *slot_out = (uint32_t)(encoded_slot - 1u);
    *generation_out = (uint32_t)(handle >> SKM_HANDLE_SLOT_BITS);

    return *generation_out != 0u;
}

static int skm_lock(skm_manager_t *manager)
{
    if (pthread_mutex_lock(&manager->lock) != 0)
        return SKM_E_LOCK;
    return SKM_OK;
}

static void skm_unlock(skm_manager_t *manager)
{
    pthread_mutex_unlock(&manager->lock);
}

static void skm_key_to_info(const skm_key_entry_t *entry,
                            skm_key_info_t *info)
{
    if (entry == NULL || info == NULL)
        return;
    memset(info, 0, sizeof(*info));
    info->handle = entry->handle;
    info->session_id = entry->session_id;
    info->hardware_handle = entry->hardware_handle;
    info->context = entry->context;
    info->serial = entry->serial;
    info->state = entry->state;
    info->flags = entry->flags;
}

static skm_session_entry_t *skm_find_active_session_locked(
        skm_manager_t *manager, skm_session_id_t session_id,
        skm_status_t *status_out)
{
    uint32_t slot;
    uint32_t generation;
    skm_session_entry_t *session;

    if (!skm_decode_handle(session_id, manager->max_sessions,
                           &slot, &generation)) {
        manager->stats.rejected_bad_session++;
        *status_out = SKM_E_BAD_SESSION;
        return NULL;
    }

    session = &manager->sessions[slot];
    if (session->state == SKM_ENTRY_ACTIVE &&
        session->id == session_id &&
        session->generation == generation) {
        return session;
    }

    if (session->generation == generation) {
        manager->stats.rejected_duplicate_session_close++;
        *status_out = SKM_E_DUPLICATE_RELEASE;
    } else if (session->state == SKM_ENTRY_ACTIVE) {
        manager->stats.rejected_stale_session++;
        *status_out = SKM_E_STALE_SESSION;
    } else {
        manager->stats.rejected_bad_session++;
        *status_out = SKM_E_BAD_SESSION;
    }

    return NULL;
}

static skm_key_entry_t *skm_find_live_key_locked(
        skm_manager_t *manager, skm_key_handle_t handle,
        skm_status_t *status_out)
{
    uint32_t slot;
    uint32_t generation;
    skm_key_entry_t *key;

    if (!skm_decode_handle(handle, manager->max_keys, &slot, &generation)) {
        manager->stats.rejected_bad_handle++;
        *status_out = SKM_E_BAD_HANDLE;
        return NULL;
    }

    key = &manager->keys[slot];
    if (key->state == SKM_ENTRY_ACTIVE &&
        key->handle == handle &&
        key->generation == generation) {
        return key;
    }

    if (key->generation == generation) {
        /*
         * The exact incarnation was removed by release or session revocation.
         * Its slot has not yet been reused with a new generation.
         */
        manager->stats.rejected_bad_handle++;
        *status_out = SKM_E_BAD_HANDLE;
    } else {
        manager->stats.rejected_stale_handle++;
        *status_out = SKM_E_STALE_HANDLE;
    }

    return NULL;
}

int skm_config_default(skm_config_t *config)
{
    if (config == NULL)
        return SKM_E_INVALID_ARGUMENT;

    memset(config, 0, sizeof(*config));
    config->max_sessions = SKM_DEFAULT_MAX_SESSIONS;
    config->max_keys = SKM_DEFAULT_MAX_KEYS;
    return SKM_OK;
}

int skm_create(const skm_config_t *config, skm_manager_t **manager_out)
{
    skm_config_t default_config;
    const skm_config_t *cfg;
    skm_manager_t *manager;
    uint32_t index;
    int rc;

    if (manager_out == NULL)
        return SKM_E_INVALID_ARGUMENT;

    if (config == NULL) {
        rc = skm_config_default(&default_config);
        if (rc != SKM_OK)
            return rc;
        cfg = &default_config;
    } else {
        cfg = config;
    }

    if (cfg->max_sessions > SKM_MAX_SESSIONS ||
        cfg->max_keys > SKM_MAX_KEYS) {
        return SKM_E_INVALID_ARGUMENT;
    }

    manager = calloc(1u, sizeof(*manager));
    if (manager == NULL)
        return SKM_E_NO_MEMORY;

    manager->max_sessions = cfg->max_sessions != 0u ?
                            cfg->max_sessions : SKM_DEFAULT_MAX_SESSIONS;
    manager->max_keys = cfg->max_keys != 0u ?
                        cfg->max_keys : SKM_DEFAULT_MAX_KEYS;
    manager->key_cleanup = cfg->key_cleanup;
    manager->cleanup_user_data = cfg->cleanup_user_data;

    manager->sessions = calloc(manager->max_sessions,
                               sizeof(manager->sessions[0]));
    manager->keys = calloc(manager->max_keys, sizeof(manager->keys[0]));
    manager->session_free_stack = calloc(manager->max_sessions,
                                         sizeof(manager->session_free_stack[0]));
    manager->key_free_stack = calloc(manager->max_keys,
                                     sizeof(manager->key_free_stack[0]));

    if (manager->sessions == NULL || manager->keys == NULL ||
        manager->session_free_stack == NULL || manager->key_free_stack == NULL) {
        free(manager->session_free_stack);
        free(manager->key_free_stack);
        free(manager->sessions);
        free(manager->keys);
        free(manager);
        return SKM_E_NO_MEMORY;
    }

    if (pthread_mutex_init(&manager->lock, NULL) != 0) {
        free(manager->session_free_stack);
        free(manager->key_free_stack);
        free(manager->sessions);
        free(manager->keys);
        free(manager);
        return SKM_E_LOCK;
    }

    for (index = 0; index < manager->max_sessions; index++)
        manager->session_free_stack[index] = index;
    manager->session_free_top = manager->max_sessions;

    for (index = 0; index < manager->max_keys; index++)
        manager->key_free_stack[index] = index;
    manager->key_free_top = manager->max_keys;

    *manager_out = manager;
    return SKM_OK;
}

int skm_destroy(skm_manager_t *manager)
{
    skm_key_info_t *reaped_keys = NULL;
    uint32_t reaped_count = 0;
    uint32_t index;
    skm_key_cleanup_fn cleanup;
    void *cleanup_context;
    int rc;

    if (manager == NULL)
        return SKM_E_INVALID_ARGUMENT;

    rc = skm_lock(manager);
    if (rc != SKM_OK)
        return rc;

    cleanup = manager->key_cleanup;
    cleanup_context = manager->cleanup_user_data;

    if (manager->stats.active_keys != 0u) {
        reaped_keys = malloc((size_t)manager->stats.active_keys *
                            sizeof(*reaped_keys));
        if (reaped_keys == NULL) {
            skm_unlock(manager);
            return SKM_E_NO_MEMORY;
        }

        for (index = 0; index < manager->max_keys; index++) {
            skm_key_entry_t *key = &manager->keys[index];
            if (key->state != SKM_ENTRY_ACTIVE)
                continue;

            skm_key_to_info(key, &reaped_keys[reaped_count]);
            reaped_count++;
            key->state = SKM_ENTRY_FREE;
            key->handle = 0;
            key->session_id = 0;
            key->hardware_handle = 0;
            key->context = NULL;
            manager->stats.active_keys--;
            manager->stats.keys_released++;
            manager->key_free_stack[manager->key_free_top++] = index;
        }
    }

    skm_unlock(manager);

    if (cleanup != NULL) {
        for (index = 0; index < reaped_count; index++)
            cleanup(&reaped_keys[index], cleanup_context);
    }
    free(reaped_keys);

    pthread_mutex_destroy(&manager->lock);
    free(manager->session_free_stack);
    free(manager->key_free_stack);
    free(manager->sessions);
    free(manager->keys);
    free(manager);
    return SKM_OK;
}

int skm_session_open(skm_manager_t *manager,
                     skm_session_id_t *session_id_out)
{
    uint32_t slot;
    uint32_t generation;
    skm_session_entry_t *session;
    int rc;

    if (manager == NULL || session_id_out == NULL)
        return SKM_E_INVALID_ARGUMENT;

    rc = skm_lock(manager);
    if (rc != SKM_OK)
        return rc;

    if (manager->session_free_top == 0u) {
        manager->stats.rejected_session_limit++;
        skm_unlock(manager);
        return SKM_E_SESSION_LIMIT;
    }

    slot = manager->session_free_stack[--manager->session_free_top];
    session = &manager->sessions[slot];
    generation = session->generation;

    if (generation == UINT32_MAX) {
        manager->session_free_stack[manager->session_free_top++] = slot;
        manager->stats.rejected_session_limit++;
        skm_unlock(manager);
        return SKM_E_SESSION_LIMIT;
    }

    generation++;
    session->generation = generation;
    session->state = SKM_ENTRY_ACTIVE;
    session->key_count = 0;
    session->reserved = 0;
    session->id = skm_encode_handle(slot, generation);

    manager->stats.sessions_created++;
    manager->stats.active_sessions++;
    if (manager->stats.active_sessions > manager->stats.peak_sessions)
        manager->stats.peak_sessions = manager->stats.active_sessions;

    *session_id_out = session->id;
    skm_unlock(manager);
    return SKM_OK;
}

static int skm_reap_session_locked(skm_manager_t *manager,
                                   skm_session_id_t session_id,
                                   int invalidated,
                                   skm_key_info_t **reaped_keys_out,
                                   uint32_t *reaped_count_out,
                                   skm_key_cleanup_fn *cleanup_out,
                                   void **cleanup_context_out)
{
    skm_session_entry_t *session;
    skm_key_info_t *reaped_keys = NULL;
    uint32_t required = 0;
    uint32_t reaped_count = 0;
    uint32_t index;
    skm_status_t status;

    session = skm_find_active_session_locked(manager, session_id, &status);
    if (session == NULL)
        return status;

    *cleanup_out = manager->key_cleanup;
    *cleanup_context_out = manager->cleanup_user_data;
    *reaped_keys_out = NULL;
    *reaped_count_out = 0;

    for (index = 0; index < manager->max_keys; index++) {
        if (manager->keys[index].state == SKM_ENTRY_ACTIVE &&
            manager->keys[index].session_id == session_id)
            required++;
    }

    if (required != 0u) {
        reaped_keys = malloc((size_t)required * sizeof(*reaped_keys));
        if (reaped_keys == NULL)
            return SKM_E_NO_MEMORY;
    }
    *reaped_keys_out = reaped_keys;

    for (index = 0; index < manager->max_keys; index++) {
        skm_key_entry_t *key = &manager->keys[index];

        if (key->state != SKM_ENTRY_ACTIVE ||
            key->session_id != session_id)
            continue;

        skm_key_to_info(key, &reaped_keys[reaped_count]);
        reaped_count++;

        key->state = SKM_ENTRY_FREE;
        key->handle = 0;
        key->session_id = 0;
        key->hardware_handle = 0;
        key->context = NULL;
        manager->key_free_stack[manager->key_free_top++] = index;
        manager->stats.active_keys--;
        manager->stats.keys_released++;
    }

    session->state = SKM_ENTRY_FREE;
    session->id = 0;
    session->key_count = 0;
    manager->session_free_stack[manager->session_free_top++] =
        (uint32_t)(session - manager->sessions);
    manager->stats.active_sessions--;

    if (invalidated)
        manager->stats.sessions_invalidated++;
    else
        manager->stats.sessions_closed++;

    *reaped_count_out = reaped_count;
    return SKM_OK;
}

int skm_session_close(skm_manager_t *manager,
                       skm_session_id_t session_id)
{
    skm_key_info_t *reaped_keys = NULL;
    uint32_t reaped_count = 0;
    skm_key_cleanup_fn cleanup = NULL;
    void *cleanup_context = NULL;
    uint32_t index;
    int rc;

    if (manager == NULL)
        return SKM_E_INVALID_ARGUMENT;

    rc = skm_lock(manager);
    if (rc != SKM_OK)
        return rc;

    rc = skm_reap_session_locked(manager, session_id, 0,
                                 &reaped_keys, &reaped_count,
                                 &cleanup, &cleanup_context);
    skm_unlock(manager);

    if (rc == SKM_OK && cleanup != NULL) {
        for (index = 0; index < reaped_count; index++)
            cleanup(&reaped_keys[index], cleanup_context);
    }
    free(reaped_keys);
    return rc;
}

int skm_session_invalidate(skm_manager_t *manager,
                           skm_session_id_t session_id)
{
    skm_key_info_t *reaped_keys = NULL;
    uint32_t reaped_count = 0;
    skm_key_cleanup_fn cleanup = NULL;
    void *cleanup_context = NULL;
    uint32_t index;
    int rc;

    if (manager == NULL)
        return SKM_E_INVALID_ARGUMENT;

    rc = skm_lock(manager);
    if (rc != SKM_OK)
        return rc;

    rc = skm_reap_session_locked(manager, session_id, 1,
                                 &reaped_keys, &reaped_count,
                                 &cleanup, &cleanup_context);
    skm_unlock(manager);

    if (rc == SKM_OK && cleanup != NULL) {
        for (index = 0; index < reaped_count; index++)
            cleanup(&reaped_keys[index], cleanup_context);
    }
    free(reaped_keys);
    return rc;
}

int skm_key_acquire(skm_manager_t *manager,
                    skm_session_id_t session_id,
                    const skm_key_request_t *request,
                    skm_key_handle_t *handle_out)
{
    skm_session_entry_t *session;
    skm_key_entry_t *key;
    uint32_t slot;
    uint32_t generation;
    skm_status_t status;
    int rc;

    if (manager == NULL || handle_out == NULL)
        return SKM_E_INVALID_ARGUMENT;

    rc = skm_lock(manager);
    if (rc != SKM_OK)
        return rc;

    session = skm_find_active_session_locked(manager, session_id, &status);
    if (session == NULL) {
        skm_unlock(manager);
        return status;
    }

    if (manager->key_free_top == 0u) {
        manager->stats.rejected_key_limit++;
        skm_unlock(manager);
        return SKM_E_KEY_LIMIT;
    }

    slot = manager->key_free_stack[--manager->key_free_top];
    key = &manager->keys[slot];
    generation = key->generation;

    if (generation == UINT32_MAX) {
        manager->key_free_stack[manager->key_free_top++] = slot;
        manager->stats.rejected_key_limit++;
        skm_unlock(manager);
        return SKM_E_KEY_LIMIT;
    }

    generation++;
    key->generation = generation;
    key->state = SKM_ENTRY_ACTIVE;
    key->session_id = session_id;
    key->serial = ++manager->key_serial;
    key->hardware_handle = request != NULL ? request->hardware_handle : 0u;
    key->context = request != NULL ? request->context : NULL;
    key->flags = request != NULL ? request->flags : 0u;
    key->handle = skm_encode_handle(slot, generation);

    session->key_count++;
    manager->stats.keys_allocated++;
    manager->stats.active_keys++;
    if (manager->stats.active_keys > manager->stats.peak_keys)
        manager->stats.peak_keys = manager->stats.active_keys;

    *handle_out = key->handle;
    skm_unlock(manager);
    return SKM_OK;
}

int skm_key_get(skm_manager_t *manager,
                skm_key_handle_t handle,
                skm_key_info_t *info_out)
{
    skm_key_entry_t *key;
    skm_status_t status;
    int rc;

    if (manager == NULL || info_out == NULL)
        return SKM_E_INVALID_ARGUMENT;

    rc = skm_lock(manager);
    if (rc != SKM_OK)
        return rc;

    key = skm_find_live_key_locked(manager, handle, &status);
    if (key == NULL) {
        skm_unlock(manager);
        return status;
    }

    skm_key_to_info(key, info_out);
    skm_unlock(manager);
    return SKM_OK;
}

int skm_key_release(skm_manager_t *manager, skm_key_handle_t handle)
{
    skm_key_entry_t *key;
    skm_key_info_t info;
    skm_key_cleanup_fn cleanup;
    void *cleanup_context;
    uint32_t session_slot;
    uint32_t session_generation;
    skm_session_entry_t *session;
    skm_status_t status;
    int rc;

    if (manager == NULL)
        return SKM_E_INVALID_ARGUMENT;

    rc = skm_lock(manager);
    if (rc != SKM_OK)
        return rc;

    if (handle == 0u) {
        manager->stats.rejected_bad_handle++;
        skm_unlock(manager);
        return SKM_E_BAD_HANDLE;
    }

    key = skm_find_live_key_locked(manager, handle, &status);
    if (key == NULL) {
        /*
         * Give repeated releases a distinct observable result while still
         * counting them as rejected release attempts.
         */
        if (status == SKM_E_BAD_HANDLE) {
            uint32_t slot;
            uint32_t generation;
            if (skm_decode_handle(handle, manager->max_keys,
                                   &slot, &generation) &&
                manager->keys[slot].generation == generation &&
                manager->keys[slot].state == SKM_ENTRY_FREE) {
                manager->stats.rejected_duplicate_key_release++;
                status = SKM_E_DUPLICATE_RELEASE;
            }
        }
        skm_unlock(manager);
        return status;
    }

    skm_key_to_info(key, &info);
    cleanup = manager->key_cleanup;
    cleanup_context = manager->cleanup_user_data;

    if (skm_decode_handle(key->session_id, manager->max_sessions,
                          &session_slot, &session_generation)) {
        session = &manager->sessions[session_slot];
        if (session->state == SKM_ENTRY_ACTIVE &&
            session->generation == session_generation &&
            session->key_count > 0u) {
            session->key_count--;
        }
    }

    key->state = SKM_ENTRY_FREE;
    key->handle = 0;
    key->session_id = 0;
    key->hardware_handle = 0;
    key->context = NULL;
    key->flags = 0;
    manager->key_free_stack[manager->key_free_top++] =
        (uint32_t)(key - manager->keys);
    manager->stats.active_keys--;
    manager->stats.keys_released++;

    skm_unlock(manager);

    if (cleanup != NULL)
        cleanup(&info, cleanup_context);

    return SKM_OK;
}

int skm_session_copy_keys(skm_manager_t *manager,
                          skm_session_id_t session_id,
                          skm_key_info_t *keys,
                          uint32_t capacity,
                          uint32_t *count_out)
{
    skm_session_entry_t *session;
    uint32_t required = 0;
    uint32_t copied = 0;
    uint32_t index;
    skm_status_t status;
    int rc;

    if (manager == NULL || count_out == NULL)
        return SKM_E_INVALID_ARGUMENT;

    rc = skm_lock(manager);
    if (rc != SKM_OK)
        return rc;

    session = skm_find_active_session_locked(manager, session_id, &status);
    if (session == NULL) {
        skm_unlock(manager);
        return status;
    }

    for (index = 0; index < manager->max_keys; index++) {
        if (manager->keys[index].state == SKM_ENTRY_ACTIVE &&
            manager->keys[index].session_id == session_id)
            required++;
    }

    *count_out = required;
    if (keys == NULL || capacity < required) {
        skm_unlock(manager);
        return SKM_E_BUFFER_SMALL;
    }

    for (index = 0; index < manager->max_keys && copied < capacity; index++) {
        skm_key_entry_t *key = &manager->keys[index];
        if (key->state == SKM_ENTRY_ACTIVE &&
            key->session_id == session_id) {
            skm_key_to_info(key, &keys[copied++]);
        }
    }

    skm_unlock(manager);
    return SKM_OK;
}

int skm_get_statistics(skm_manager_t *manager,
                       skm_statistics_t *statistics_out)
{
    int rc;

    if (manager == NULL || statistics_out == NULL)
        return SKM_E_INVALID_ARGUMENT;

    rc = skm_lock(manager);
    if (rc != SKM_OK)
        return rc;

    *statistics_out = manager->stats;
    skm_unlock(manager);
    return SKM_OK;
}

const char *skm_strerror(int status)
{
    switch (status) {
    case SKM_OK:
        return "success";
    case SKM_E_INVALID_ARGUMENT:
        return "invalid argument";
    case SKM_E_NO_MEMORY:
        return "out of memory";
    case SKM_E_SESSION_LIMIT:
        return "session table capacity exceeded";
    case SKM_E_KEY_LIMIT:
        return "session-key table capacity exceeded";
    case SKM_E_BAD_SESSION:
        return "unknown or forged session identifier";
    case SKM_E_BAD_HANDLE:
        return "unknown or released key handle";
    case SKM_E_STALE_HANDLE:
        return "key handle generation is stale";
    case SKM_E_STALE_SESSION:
        return "session identifier generation is stale";
    case SKM_E_DUPLICATE_RELEASE:
        return "duplicate release or close";
    case SKM_E_LOCK:
        return "mutex lock failed";
    case SKM_E_BUFFER_SMALL:
        return "output buffer too small";
    default:
        return "unknown session-key manager error";
    }
}
