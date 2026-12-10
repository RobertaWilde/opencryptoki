#define _POSIX_C_SOURCE 200809L

#include "session_key_mgr.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures;

#define CHECK(condition) do { \
    if (!(condition)) { \
        printf("  CHECK failed %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        g_failures++; \
    } \
} while (0)

#define CHECK_RC(expression, expected) do { \
    int check_rc = (expression); \
    if (check_rc != (expected)) { \
        printf("  CHECK_RC failed %s:%d: %s -> %d, expected %d (%s)\n", \
               __FILE__, __LINE__, #expression, check_rc, (expected), \
               skm_strerror(check_rc)); \
        g_failures++; \
    } \
} while (0)

static int compare_uint64(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static int handles_unique(uint64_t *handles, size_t count, const char *label)
{
    size_t index;

    if (count < 2)
        return 1;

    qsort(handles, count, sizeof(handles[0]), compare_uint64);
    for (index = 1; index < count; index++) {
        if (handles[index] == handles[index - 1]) {
            printf("  duplicate handle in %s at %zu: %016llx\n",
                   label, index, (unsigned long long)handles[index]);
            g_failures++;
            return 0;
        }
    }
    return 1;
}

static int barrier_wait_ok(pthread_barrier_t *barrier)
{
    int result = pthread_barrier_wait(barrier);
    return result == 0 || result == PTHREAD_BARRIER_SERIAL_THREAD;
}

typedef struct cleanup_recorder {
    pthread_mutex_t mutex;
    unsigned long calls;
    skm_key_handle_t last_handle;
} cleanup_recorder_t;

static void record_cleanup(const skm_key_info_t *key, void *user_data)
{
    cleanup_recorder_t *recorder = (cleanup_recorder_t *)user_data;

    pthread_mutex_lock(&recorder->mutex);
    recorder->calls++;
    recorder->last_handle = key->handle;
    pthread_mutex_unlock(&recorder->mutex);
}

static void test_config_and_null_arguments(void)
{
    skm_config_t config;
    skm_manager_t *manager = NULL;

    printf("[test] config and null arguments\n");
    CHECK_RC(skm_config_default(&config), SKM_OK);
    CHECK(config.max_sessions == SKM_DEFAULT_MAX_SESSIONS);
    CHECK(config.max_keys == SKM_DEFAULT_MAX_KEYS);

    CHECK_RC(skm_create(NULL, &manager), SKM_OK);
    CHECK(manager != NULL);
    CHECK_RC(skm_destroy(manager), SKM_OK);

    CHECK_RC(skm_create(&config, NULL), SKM_E_INVALID_ARGUMENT);
    CHECK_RC(skm_destroy(NULL), SKM_E_INVALID_ARGUMENT);
    CHECK_RC(skm_session_open(NULL, &(skm_session_id_t) { 0 }),
             SKM_E_INVALID_ARGUMENT);
    CHECK_RC(skm_key_acquire(NULL, 1, NULL, &(skm_key_handle_t) { 0 }),
             SKM_E_INVALID_ARGUMENT);
    CHECK_RC(skm_key_get(NULL, 1, &(skm_key_info_t) { 0 }),
             SKM_E_INVALID_ARGUMENT);
    CHECK_RC(skm_key_release(NULL, 1), SKM_E_INVALID_ARGUMENT);
    CHECK(skm_strerror(SKM_E_KEY_LIMIT) != NULL);
}

static void test_rejects_oversized_config(void)
{
    skm_config_t config;
    skm_manager_t *manager = (skm_manager_t *)&manager;

    printf("[test] hard capacity configuration\n");
    skm_config_default(&config);
    config.max_sessions = SKM_MAX_SESSIONS + 1u;
    CHECK_RC(skm_create(&config, &manager), SKM_E_INVALID_ARGUMENT);

    skm_config_default(&config);
    config.max_keys = SKM_MAX_KEYS + 1u;
    CHECK_RC(skm_create(&config, &manager), SKM_E_INVALID_ARGUMENT);
}

static void test_single_session(void)
{
    skm_config_t config;
    skm_manager_t *manager = NULL;
    skm_session_id_t session;
    skm_key_handle_t first[64];
    skm_key_handle_t second[64];
    skm_key_handle_t combined[128];
    skm_key_info_t info;
    skm_statistics_t stats;
    unsigned index;

    printf("[test] single session handle uniqueness and reincarnation\n");
    skm_config_default(&config);
    config.max_sessions = 4;
    config.max_keys = 128;
    CHECK_RC(skm_create(&config, &manager), SKM_OK);
    CHECK_RC(skm_session_open(manager, &session), SKM_OK);
    CHECK(session != 0);

    for (index = 0; index < 64; index++) {
        skm_key_request_t request;
        memset(&request, 0, sizeof(request));
        request.hardware_handle = 0x1000u + index;
        request.context = (void *)(uintptr_t)(index + 1u);
        CHECK_RC(skm_key_acquire(manager, session, &request, &first[index]),
                 SKM_OK);
        CHECK(first[index] != 0);
        CHECK_RC(skm_key_get(manager, first[index], &info), SKM_OK);
        CHECK(info.session_id == session);
        CHECK(info.hardware_handle == 0x1000u + index);
        CHECK(info.context == (void *)(uintptr_t)(index + 1u));
        CHECK(info.serial == (uint64_t)(index + 1u));
    }

    memcpy(combined, first, sizeof(first));
    CHECK(handles_unique(combined, 64, "single-session first generation"));

    for (index = 0; index < 64; index++)
        CHECK_RC(skm_key_release(manager, first[index]), SKM_OK);

    CHECK_RC(skm_key_get(manager, first[0], &info), SKM_E_BAD_HANDLE);
    CHECK_RC(skm_key_release(manager, first[0]), SKM_E_DUPLICATE_RELEASE);

    for (index = 0; index < 64; index++) {
        CHECK_RC(skm_key_acquire(manager, session, NULL, &second[index]),
                 SKM_OK);
        CHECK(second[index] != first[index]);
    }

    memcpy(combined, first, sizeof(first));
    memcpy(combined + 64, second, sizeof(second));
    CHECK(handles_unique(combined, 128, "single-session across release"));

    for (index = 0; index < 64; index++)
        CHECK_RC(skm_key_release(manager, second[index]), SKM_OK);
    CHECK_RC(skm_session_close(manager, session), SKM_OK);
    CHECK_RC(skm_session_close(manager, session), SKM_E_DUPLICATE_RELEASE);

    CHECK_RC(skm_get_statistics(manager, &stats), SKM_OK);
    CHECK(stats.sessions_created == 1);
    CHECK(stats.sessions_closed == 1);
    CHECK(stats.keys_allocated == 128);
    CHECK(stats.keys_released == 128);
    CHECK(stats.rejected_duplicate_key_release >= 1);
    CHECK(stats.rejected_duplicate_session_close >= 1);
    CHECK(stats.active_sessions == 0);
    CHECK(stats.active_keys == 0);

    CHECK_RC(skm_destroy(manager), SKM_OK);
}

static void test_multiple_sessions(void)
{
    skm_config_t config;
    skm_manager_t *manager = NULL;
    skm_session_id_t sessions[16];
    skm_key_handle_t handles[16 * 8];
    uint32_t count;
    unsigned session_index;
    unsigned key_index;
    unsigned handle_index = 0;

    printf("[test] multiple sessions\n");
    skm_config_default(&config);
    config.max_sessions = 32;
    config.max_keys = 256;
    CHECK_RC(skm_create(&config, &manager), SKM_OK);

    for (session_index = 0; session_index < 16; session_index++) {
        CHECK_RC(skm_session_open(manager, &sessions[session_index]), SKM_OK);
        CHECK_RC(skm_session_copy_keys(manager, sessions[session_index],
                                      NULL, 0, &count), SKM_E_BUFFER_SMALL);
        CHECK(count == 0);

        for (key_index = 0; key_index < 8; key_index++) {
            skm_key_request_t request;
            memset(&request, 0, sizeof(request));
            request.hardware_handle =
                (uint64_t)(session_index * 100u + key_index);
            CHECK_RC(skm_key_acquire(manager, sessions[session_index],
                                     &request, &handles[handle_index++]),
                     SKM_OK);
        }

        CHECK_RC(skm_session_copy_keys(manager, sessions[session_index],
                                      NULL, 0, &count), SKM_E_BUFFER_SMALL);
        CHECK(count == 8);
    }

    CHECK(handle_index == 128);
    CHECK(handles_unique(handles, 128, "multiple sessions"));

    for (session_index = 0; session_index < 16; session_index++) {
        skm_key_info_t keys[8];
        CHECK_RC(skm_session_copy_keys(manager, sessions[session_index],
                                      keys, 8, &count), SKM_OK);
        CHECK(count == 8);
        for (key_index = 0; key_index < 8; key_index++)
            CHECK(keys[key_index].session_id == sessions[session_index]);
        CHECK_RC(skm_session_close(manager, sessions[session_index]), SKM_OK);
    }

    CHECK_RC(skm_destroy(manager), SKM_OK);
}

static void test_exhaustion(void)
{
    skm_config_t config;
    skm_manager_t *manager = NULL;
    skm_session_id_t sessions[4];
    skm_key_handle_t keys[16];
    skm_key_handle_t replacement;
    skm_statistics_t stats;
    unsigned index;

    printf("[test] session and key table exhaustion\n");
    skm_config_default(&config);
    config.max_sessions = 4;
    config.max_keys = 16;
    CHECK_RC(skm_create(&config, &manager), SKM_OK);

    for (index = 0; index < 4; index++)
        CHECK_RC(skm_session_open(manager, &sessions[index]), SKM_OK);
    CHECK_RC(skm_session_open(manager, &(skm_session_id_t) { 0 }),
             SKM_E_SESSION_LIMIT);

    for (index = 0; index < 16; index++)
        CHECK_RC(skm_key_acquire(manager, sessions[0], NULL, &keys[index]),
                 SKM_OK);
    CHECK_RC(skm_key_acquire(manager, sessions[0], NULL,
                             &(skm_key_handle_t) { 0 }), SKM_E_KEY_LIMIT);

    CHECK(handles_unique(keys, 16, "exhausted key table"));
    CHECK_RC(skm_get_statistics(manager, &stats), SKM_OK);
    CHECK(stats.active_sessions == 4);
    CHECK(stats.active_keys == 16);
    CHECK(stats.peak_sessions == 4);
    CHECK(stats.peak_keys == 16);
    CHECK(stats.rejected_session_limit == 1);
    CHECK(stats.rejected_key_limit == 1);

    CHECK_RC(skm_key_release(manager, keys[0]), SKM_OK);
    CHECK_RC(skm_key_acquire(manager, sessions[0], NULL, &replacement), SKM_OK);
    CHECK(replacement != keys[0]);

    {
        uint64_t combined[17];
        memcpy(combined, keys, sizeof(keys));
        combined[16] = replacement;
        CHECK(handles_unique(combined, 17, "after exhaustion recycle"));
    }

    CHECK_RC(skm_key_acquire(manager, sessions[0], NULL,
                             &(skm_key_handle_t) { 0 }), SKM_E_KEY_LIMIT);

    for (index = 1; index < 16; index++)
        CHECK_RC(skm_key_release(manager, keys[index]), SKM_OK);
    CHECK_RC(skm_key_release(manager, replacement), SKM_OK);
    for (index = 0; index < 4; index++)
        CHECK_RC(skm_session_close(manager, sessions[index]), SKM_OK);

    CHECK_RC(skm_destroy(manager), SKM_OK);
}

static void test_invalidation_and_forged_ids(void)
{
    skm_config_t config;
    skm_manager_t *manager = NULL;
    cleanup_recorder_t recorder;
    skm_session_id_t session;
    skm_session_id_t new_session;
    skm_key_handle_t old_keys[12];
    skm_key_handle_t new_keys[5];
    uint64_t all_handles[17];
    skm_key_info_t snapshot[12];
    uint32_t count;
    skm_statistics_t stats;
    unsigned index;
    static const uint64_t forged_sessions[] = {
        0, 1, 2, UINT64_MAX, UINT64_C(0x123456789abcdef0),
        UINT64_C(0x0000000100000001)
    };
    static const uint64_t forged_keys[] = {
        0, 1, UINT64_MAX, UINT64_C(0xabcdef0123456789),
        UINT64_C(0x0000000200000003)
    };

    printf("[test] invalidation, forged identifiers and cleanup once\n");
    memset(&recorder, 0, sizeof(recorder));
    CHECK(pthread_mutex_init(&recorder.mutex, NULL) == 0);

    skm_config_default(&config);
    config.max_sessions = 8;
    config.max_keys = 64;
    config.key_cleanup = record_cleanup;
    config.cleanup_user_data = &recorder;
    CHECK_RC(skm_create(&config, &manager), SKM_OK);
    CHECK_RC(skm_session_open(manager, &session), SKM_OK);

    for (index = 0; index < 12; index++) {
        skm_key_request_t request;
        memset(&request, 0, sizeof(request));
        request.hardware_handle = 0x8000u + index;
        CHECK_RC(skm_key_acquire(manager, session, &request, &old_keys[index]),
                 SKM_OK);
    }

    CHECK_RC(skm_session_copy_keys(manager, session, NULL, 0, &count),
             SKM_E_BUFFER_SMALL);
    CHECK(count == 12);
    CHECK_RC(skm_session_copy_keys(manager, session, snapshot, 12, &count),
             SKM_OK);
    CHECK(count == 12);
    {
        int seen_hardware[12] = {0};
        for (index = 0; index < 12; index++) {
            uint64_t offset = snapshot[index].hardware_handle - 0x8000u;
            CHECK(offset < 12u);
            if (offset < 12u) {
                CHECK(seen_hardware[offset] == 0);
                seen_hardware[offset] = 1;
            }
            CHECK(snapshot[index].session_id == session);
        }
    }

    CHECK_RC(skm_session_invalidate(manager, session), SKM_OK);
    CHECK(recorder.calls == 12);

    for (index = 0; index < 12; index++) {
        skm_key_info_t info;
        CHECK_RC(skm_key_get(manager, old_keys[index], &info),
                 SKM_E_BAD_HANDLE);
        CHECK_RC(skm_key_release(manager, old_keys[index]),
                 SKM_E_DUPLICATE_RELEASE);
    }
    CHECK(recorder.calls == 12);

    CHECK_RC(skm_session_invalidate(manager, session),
             SKM_E_DUPLICATE_RELEASE);
    CHECK_RC(skm_session_close(manager, session), SKM_E_DUPLICATE_RELEASE);

    for (index = 0; index < sizeof(forged_sessions) / sizeof(forged_sessions[0]);
         index++) {
        skm_key_handle_t handle = 0xdeadbeef;
        int rc = skm_key_acquire(manager, forged_sessions[index], NULL,
                                 &handle);
        CHECK(rc == SKM_E_BAD_SESSION || rc == SKM_E_STALE_SESSION);
        CHECK(handle == 0xdeadbeef);
        CHECK(skm_session_close(manager, forged_sessions[index]) != SKM_OK);
        CHECK(skm_session_invalidate(manager, forged_sessions[index]) !=
              SKM_OK);
    }

    for (index = 0; index < sizeof(forged_keys) / sizeof(forged_keys[0]);
         index++) {
        skm_key_info_t info;
        CHECK(skm_key_get(manager, forged_keys[index], &info) != SKM_OK);
        CHECK(skm_key_release(manager, forged_keys[index]) != SKM_OK);
    }

    CHECK_RC(skm_get_statistics(manager, &stats), SKM_OK);
    CHECK(stats.active_sessions == 0);
    CHECK(stats.active_keys == 0);
    CHECK(stats.sessions_invalidated == 1);
    CHECK(stats.rejected_bad_session >= 12);
    CHECK(stats.rejected_bad_handle >= 12);

    CHECK_RC(skm_session_open(manager, &new_session), SKM_OK);
    CHECK(new_session != session);
    for (index = 0; index < 5; index++)
        CHECK_RC(skm_key_acquire(manager, new_session, NULL,
                                 &new_keys[index]), SKM_OK);

    memcpy(all_handles, old_keys, sizeof(old_keys));
    memcpy(all_handles + 12, new_keys, sizeof(new_keys));
    CHECK(handles_unique(all_handles, 17, "invalidated session reincarnation"));

    CHECK_RC(skm_session_close(manager, new_session), SKM_OK);
    CHECK(recorder.calls == 17);

    CHECK_RC(skm_destroy(manager), SKM_OK);
    CHECK(pthread_mutex_destroy(&recorder.mutex) == 0);
}

typedef struct release_thread_arg {
    skm_manager_t *manager;
    skm_key_handle_t handle;
    int result;
} release_thread_arg_t;

static void *release_one_thread(void *argument)
{
    release_thread_arg_t *arg = (release_thread_arg_t *)argument;
    arg->result = skm_key_release(arg->manager, arg->handle);
    return NULL;
}

static void test_concurrent_duplicate_release(void)
{
    skm_config_t config;
    skm_manager_t *manager = NULL;
    cleanup_recorder_t recorder;
    skm_session_id_t session;
    skm_key_handle_t handle;
    pthread_t threads[16];
    release_thread_arg_t args[16];
    unsigned index;
    unsigned success_count = 0;
    unsigned duplicate_count = 0;

    printf("[test] concurrent duplicate release\n");
    memset(&recorder, 0, sizeof(recorder));
    CHECK(pthread_mutex_init(&recorder.mutex, NULL) == 0);

    skm_config_default(&config);
    config.max_sessions = 4;
    config.max_keys = 8;
    config.key_cleanup = record_cleanup;
    config.cleanup_user_data = &recorder;
    CHECK_RC(skm_create(&config, &manager), SKM_OK);
    CHECK_RC(skm_session_open(manager, &session), SKM_OK);
    CHECK_RC(skm_key_acquire(manager, session, NULL, &handle), SKM_OK);

    for (index = 0; index < 16; index++) {
        args[index].manager = manager;
        args[index].handle = handle;
        args[index].result = 0;
        CHECK(pthread_create(&threads[index], NULL, release_one_thread,
                             &args[index]) == 0);
    }
    for (index = 0; index < 16; index++)
        CHECK(pthread_join(threads[index], NULL) == 0);

    for (index = 0; index < 16; index++) {
        if (args[index].result == SKM_OK)
            success_count++;
        else if (args[index].result == SKM_E_DUPLICATE_RELEASE)
            duplicate_count++;
        else
            CHECK(0);
    }

    CHECK(success_count == 1);
    CHECK(duplicate_count == 15);
    CHECK(recorder.calls == 1);
    CHECK_RC(skm_key_release(manager, handle), SKM_E_DUPLICATE_RELEASE);
    CHECK(recorder.calls == 1);

    CHECK_RC(skm_session_close(manager, session), SKM_OK);
    CHECK(recorder.calls == 1);
    CHECK_RC(skm_destroy(manager), SKM_OK);
    CHECK(pthread_mutex_destroy(&recorder.mutex) == 0);
}

typedef struct stress_worker_arg {
    skm_manager_t *manager;
    skm_session_id_t session;
    int thread_index;
    int cycles;
    skm_key_handle_t *handles;
    int *acquire_results;
    int *get_results;
    int *release_results;
    int failures;
} stress_worker_arg_t;

static void *stress_worker(void *argument)
{
    stress_worker_arg_t *arg = (stress_worker_arg_t *)argument;
    int cycle;

    for (cycle = 0; cycle < arg->cycles; cycle++) {
        skm_key_request_t request;
        skm_key_info_t info;
        memset(&request, 0, sizeof(request));
        request.hardware_handle =
            (uint64_t)(arg->thread_index * 1000003 + cycle);

        arg->acquire_results[cycle] =
            skm_key_acquire(arg->manager, arg->session, &request,
                            &arg->handles[cycle]);
        if (arg->acquire_results[cycle] != SKM_OK) {
            arg->failures++;
            continue;
        }

        arg->get_results[cycle] =
            skm_key_get(arg->manager, arg->handles[cycle], &info);
        if (arg->get_results[cycle] != SKM_OK ||
            info.hardware_handle != request.hardware_handle)
            arg->failures++;

        arg->release_results[cycle] =
            skm_key_release(arg->manager, arg->handles[cycle]);
        if (arg->release_results[cycle] != SKM_OK)
            arg->failures++;
    }
    return NULL;
}

static void test_concurrent_acquire_release(void)
{
    enum { THREAD_COUNT = 32, CYCLES = 100 };
    skm_config_t config;
    skm_manager_t *manager = NULL;
    skm_session_id_t session;
    pthread_t threads[THREAD_COUNT];
    stress_worker_arg_t args[THREAD_COUNT];
    skm_key_handle_t *all_handles;
    size_t total = (size_t)THREAD_COUNT * CYCLES;
    unsigned thread_index;
    int cycle;
    size_t offset;

    printf("[test] concurrent acquire/release (%d threads x %d)\n",
           THREAD_COUNT, CYCLES);
    skm_config_default(&config);
    config.max_sessions = 32;
    config.max_keys = 256;
    CHECK_RC(skm_create(&config, &manager), SKM_OK);
    CHECK_RC(skm_session_open(manager, &session), SKM_OK);

    all_handles = calloc(total, sizeof(*all_handles));
    CHECK(all_handles != NULL);

    for (thread_index = 0; thread_index < THREAD_COUNT; thread_index++) {
        args[thread_index].manager = manager;
        args[thread_index].session = session;
        args[thread_index].thread_index = (int)thread_index;
        args[thread_index].cycles = CYCLES;
        args[thread_index].handles = calloc(CYCLES, sizeof(skm_key_handle_t));
        args[thread_index].acquire_results = calloc(CYCLES, sizeof(int));
        args[thread_index].get_results = calloc(CYCLES, sizeof(int));
        args[thread_index].release_results = calloc(CYCLES, sizeof(int));
        args[thread_index].failures = 0;
        CHECK(args[thread_index].handles != NULL);
        CHECK(pthread_create(&threads[thread_index], NULL, stress_worker,
                             &args[thread_index]) == 0);
    }

    for (thread_index = 0; thread_index < THREAD_COUNT; thread_index++) {
        CHECK(pthread_join(threads[thread_index], NULL) == 0);
        CHECK(args[thread_index].failures == 0);
        for (cycle = 0; cycle < CYCLES; cycle++) {
            CHECK(args[thread_index].acquire_results[cycle] == SKM_OK);
            CHECK(args[thread_index].get_results[cycle] == SKM_OK);
            CHECK(args[thread_index].release_results[cycle] == SKM_OK);
        }
    }

    offset = 0;
    for (thread_index = 0; thread_index < THREAD_COUNT; thread_index++) {
        memcpy(all_handles + offset, args[thread_index].handles,
               CYCLES * sizeof(skm_key_handle_t));
        offset += CYCLES;
    }
    CHECK(handles_unique(all_handles, total, "concurrent stress"));

    for (thread_index = 0; thread_index < THREAD_COUNT; thread_index++) {
        free(args[thread_index].handles);
        free(args[thread_index].acquire_results);
        free(args[thread_index].get_results);
        free(args[thread_index].release_results);
    }
    free(all_handles);
    CHECK_RC(skm_session_close(manager, session), SKM_OK);
    CHECK_RC(skm_destroy(manager), SKM_OK);
}

typedef struct holder_arg {
    skm_manager_t *manager;
    skm_session_id_t session;
    pthread_barrier_t *ready;
    pthread_barrier_t *release_barrier;
    skm_key_handle_t handle;
    int acquire_result;
    int release_result;
} holder_arg_t;

static void *holder_worker(void *argument)
{
    holder_arg_t *arg = (holder_arg_t *)argument;
    arg->acquire_result =
        skm_key_acquire(arg->manager, arg->session, NULL, &arg->handle);
    pthread_barrier_wait(arg->ready);
    pthread_barrier_wait(arg->release_barrier);
    arg->release_result = skm_key_release(arg->manager, arg->handle);
    return NULL;
}

typedef struct contender_arg {
    skm_manager_t *manager;
    skm_session_id_t session;
    int result;
} contender_arg_t;

static void *contender_worker(void *argument)
{
    contender_arg_t *arg = (contender_arg_t *)argument;
    skm_key_handle_t handle = 0;
    arg->result = skm_key_acquire(arg->manager, arg->session, NULL, &handle);
    return NULL;
}

static void test_concurrent_table_full(void)
{
    enum { HOLDERS = 64, CONTENDERS = 128 };
    skm_config_t config;
    skm_manager_t *manager = NULL;
    skm_session_id_t session;
    pthread_t holder_threads[HOLDERS];
    pthread_t contender_threads[CONTENDERS];
    holder_arg_t holders[HOLDERS];
    contender_arg_t contenders[CONTENDERS];
    pthread_barrier_t ready;
    pthread_barrier_t release_barrier;
    skm_key_handle_t handles[HOLDERS];
    skm_statistics_t stats;
    unsigned index;
    unsigned acquired = 0;
    unsigned limit_rejected = 0;

    printf("[test] concurrent allocation at hard capacity\n");
    skm_config_default(&config);
    config.max_sessions = 8;
    config.max_keys = HOLDERS;
    CHECK_RC(skm_create(&config, &manager), SKM_OK);
    CHECK_RC(skm_session_open(manager, &session), SKM_OK);
    CHECK(pthread_barrier_init(&ready, NULL, HOLDERS + 1u) == 0);
    CHECK(pthread_barrier_init(&release_barrier, NULL, HOLDERS + 1u) == 0);

    for (index = 0; index < HOLDERS; index++) {
        holders[index].manager = manager;
        holders[index].session = session;
        holders[index].ready = &ready;
        holders[index].release_barrier = &release_barrier;
        holders[index].handle = 0;
        holders[index].acquire_result = -999;
        holders[index].release_result = -999;
        CHECK(pthread_create(&holder_threads[index], NULL, holder_worker,
                             &holders[index]) == 0);
    }

    CHECK(barrier_wait_ok(&ready));
    for (index = 0; index < HOLDERS; index++) {
        CHECK(holders[index].acquire_result == SKM_OK);
        handles[index] = holders[index].handle;
        if (holders[index].acquire_result == SKM_OK)
            acquired++;
    }
    CHECK(acquired == HOLDERS);
    CHECK(handles_unique(handles, HOLDERS, "full-table holders"));
    CHECK_RC(skm_get_statistics(manager, &stats), SKM_OK);
    CHECK(stats.active_keys == HOLDERS);

    CHECK_RC(skm_key_acquire(manager, session, NULL,
                             &(skm_key_handle_t) { 0 }), SKM_E_KEY_LIMIT);

    for (index = 0; index < CONTENDERS; index++) {
        contenders[index].manager = manager;
        contenders[index].session = session;
        contenders[index].result = 0;
        CHECK(pthread_create(&contender_threads[index], NULL,
                             contender_worker, &contenders[index]) == 0);
    }
    for (index = 0; index < CONTENDERS; index++) {
        CHECK(pthread_join(contender_threads[index], NULL) == 0);
        CHECK(contenders[index].result == SKM_E_KEY_LIMIT);
        if (contenders[index].result == SKM_E_KEY_LIMIT)
            limit_rejected++;
    }
    CHECK(limit_rejected == CONTENDERS);

    CHECK(barrier_wait_ok(&release_barrier));
    for (index = 0; index < HOLDERS; index++) {
        CHECK(pthread_join(holder_threads[index], NULL) == 0);
        CHECK(holders[index].release_result == SKM_OK);
    }

    CHECK_RC(skm_get_statistics(manager, &stats), SKM_OK);
    CHECK(stats.active_keys == 0);
    CHECK(stats.rejected_key_limit >= CONTENDERS + 1u);

    CHECK(pthread_barrier_destroy(&ready) == 0);
    CHECK(pthread_barrier_destroy(&release_barrier) == 0);
    CHECK_RC(skm_session_close(manager, session), SKM_OK);
    CHECK_RC(skm_destroy(manager), SKM_OK);
}

int main(void)
{
    test_config_and_null_arguments();
    test_rejects_oversized_config();
    test_single_session();
    test_multiple_sessions();
    test_exhaustion();
    test_invalidation_and_forged_ids();
    test_concurrent_duplicate_release();
    test_concurrent_acquire_release();
    test_concurrent_table_full();

    if (g_failures != 0) {
        printf("\nSESSION_KEY_MANAGER_TEST_FAIL failures=%d\n", g_failures);
        return 1;
    }

    printf("\nSESSION_KEY_MANAGER_TEST_PASS\n");
    return 0;
}
