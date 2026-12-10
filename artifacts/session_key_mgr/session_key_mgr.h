/*
 * Session-key lease manager for a cryptographic service.
 *
 * The manager owns a fixed-capacity table of session-key leases and the
 * sessions that may use them.  Every issued handle contains a stable slot
 * index plus a per-slot generation.  Reusing a table slot therefore produces
 * a new handle; a released or invalidated handle can never be accepted as a
 * live handle after its slot has been reincarnated.
 *
 * The implementation is C99/POSIX and uses one mutex for all table state.
 * It does not perform cryptographic operations or allocate key material; the
 * service supplies the hardware key handle and/or context in
 * skm_key_request_t and optionally receives cleanup callbacks.
 */
#ifndef SESSION_KEY_MGR_H
#define SESSION_KEY_MGR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SKM_API_VERSION 1u

/* Compile-time hard limits.  skm_create() rejects larger configurations. */
#define SKM_MAX_SESSIONS 1024u
#define SKM_MAX_KEYS 4096u

#define SKM_DEFAULT_MAX_SESSIONS 64u
#define SKM_DEFAULT_MAX_KEYS 256u

#define SKM_HANDLE_SLOT_BITS 32u
#define SKM_HANDLE_SLOT_MASK UINT64_C(0xffffffff)

typedef uint64_t skm_session_id_t;
typedef uint64_t skm_key_handle_t;

typedef struct skm_manager skm_manager_t;

typedef enum skm_status {
    SKM_OK = 0,
    SKM_E_INVALID_ARGUMENT = -1,
    SKM_E_NO_MEMORY = -2,
    SKM_E_SESSION_LIMIT = -3,
    SKM_E_KEY_LIMIT = -4,
    SKM_E_BAD_SESSION = -5,
    SKM_E_BAD_HANDLE = -6,
    SKM_E_STALE_HANDLE = -7,
    SKM_E_STALE_SESSION = -8,
    SKM_E_DUPLICATE_RELEASE = -9,
    SKM_E_LOCK = -10,
    SKM_E_BUFFER_SMALL = -11
} skm_status_t;

typedef struct skm_key_info {
    skm_key_handle_t handle;
    skm_session_id_t session_id;
    uint64_t hardware_handle;
    void *context;
    uint64_t serial;
    uint32_t state;
    uint32_t flags;
} skm_key_info_t;

typedef struct skm_key_request {
    uint64_t hardware_handle;
    void *context;
    uint32_t flags;
    uint32_t reserved;
} skm_key_request_t;

typedef void (*skm_key_cleanup_fn)(const skm_key_info_t *key, void *user_data);

typedef struct skm_config {
    uint32_t max_sessions;
    uint32_t max_keys;
    uint32_t flags;
    uint32_t reserved;
    skm_key_cleanup_fn key_cleanup;
    void *cleanup_user_data;
} skm_config_t;

typedef struct skm_statistics {
    uint64_t sessions_created;
    uint64_t sessions_closed;
    uint64_t sessions_invalidated;
    uint64_t keys_allocated;
    uint64_t keys_released;
    uint64_t rejected_bad_session;
    uint64_t rejected_bad_handle;
    uint64_t rejected_stale_handle;
    uint64_t rejected_stale_session;
    uint64_t rejected_duplicate_key_release;
    uint64_t rejected_duplicate_session_close;
    uint64_t rejected_session_limit;
    uint64_t rejected_key_limit;
    uint32_t active_sessions;
    uint32_t active_keys;
    uint32_t peak_sessions;
    uint32_t peak_keys;
} skm_statistics_t;

/* Fill config with safe defaults.  Returns SKM_OK or SKM_E_INVALID_ARGUMENT. */
int skm_config_default(skm_config_t *config);

/*
 * Create a manager.  A NULL config selects defaults.  Zero max_sessions or
 * max_keys also selects the corresponding default; values above the compile
 * time maxima are rejected.  The manager and all tables are allocated once
 * and never grow.
 */
int skm_create(const skm_config_t *config, skm_manager_t **manager_out);

/*
 * Destroy the manager.  Active key leases are reaped and the optional cleanup
 * callback is invoked exactly once for each active key.  Concurrent calls on
 * the same manager during destruction are not supported.
 */
int skm_destroy(skm_manager_t *manager);

/* Allocate a validated session identifier. */
int skm_session_open(skm_manager_t *manager, skm_session_id_t *session_id_out);

/*
 * Close a session and release all key leases bound to it.  This is the normal
 * session teardown path.  Repeated close of the same identifier is rejected.
 */
int skm_session_close(skm_manager_t *manager, skm_session_id_t session_id);

/*
 * Revoke a session after timeout, authentication failure or hardware invalidation.
 * All bound key handles become invalid immediately and cleanup callbacks run.
 */
int skm_session_invalidate(skm_manager_t *manager, skm_session_id_t session_id);

/*
 * Allocate one unique session-key handle for an active session.
 * request may be NULL.  The returned handle is unique for the lifetime of
 * this manager and is bound to the supplied session identifier.
 */
int skm_key_acquire(skm_manager_t *manager,
                    skm_session_id_t session_id,
                    const skm_key_request_t *request,
                    skm_key_handle_t *handle_out);

/* Copy the current lease information for a live handle. */
int skm_key_get(skm_manager_t *manager,
               skm_key_handle_t handle,
               skm_key_info_t *info_out);

/*
 * Release one key lease.  The optional cleanup callback runs exactly once for
 * the winning release.  A second release of the same handle returns
 * SKM_E_DUPLICATE_RELEASE and does not invoke cleanup again.
 */
int skm_key_release(skm_manager_t *manager, skm_key_handle_t handle);

/*
 * Copy active key leases for a session.  If keys is NULL or capacity is too
 * small, SKM_E_BUFFER_SMALL is returned and count_out receives the required
 * number.  This is useful when the service must destroy hardware key objects
 * before or alongside session revocation.
 */
int skm_session_copy_keys(skm_manager_t *manager,
                          skm_session_id_t session_id,
                          skm_key_info_t *keys,
                          uint32_t capacity,
                          uint32_t *count_out);

/* Copy observable counters and current occupancy. */
int skm_get_statistics(skm_manager_t *manager, skm_statistics_t *statistics_out);

const char *skm_strerror(int status);

#ifdef __cplusplus
}
#endif

#endif /* SESSION_KEY_MGR_H */
