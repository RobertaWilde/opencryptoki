#define _POSIX_C_SOURCE 200809L

#include "session_key_mgr.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define THREADS 64u
#define CYCLES 2000u

typedef struct stress_arg {
    skm_manager_t *manager;
    skm_session_id_t session;
    unsigned thread_id;
    uint64_t *handles;
    unsigned failures;
} stress_arg_t;

static int compare_u64(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static void *stress_worker(void *argument)
{
    stress_arg_t *arg = (stress_arg_t *)argument;
    unsigned cycle;

    for (cycle = 0; cycle < CYCLES; cycle++) {
        skm_key_request_t request;
        skm_key_info_t info;
        skm_key_handle_t handle = 0;
        int rc;

        request.hardware_handle =
            (uint64_t)arg->thread_id * 1000000ull + cycle;
        request.context = NULL;
        request.flags = 0;
        request.reserved = 0;

        rc = skm_key_acquire(arg->manager, arg->session, &request, &handle);
        if (rc != SKM_OK || handle == 0) {
            arg->failures++;
            continue;
        }
        arg->handles[arg->thread_id * CYCLES + cycle] = handle;

        rc = skm_key_get(arg->manager, handle, &info);
        if (rc != SKM_OK || info.hardware_handle != request.hardware_handle)
            arg->failures++;

        rc = skm_key_release(arg->manager, handle);
        if (rc != SKM_OK)
            arg->failures++;
    }
    return NULL;
}

int main(void)
{
    skm_config_t config;
    skm_manager_t *manager = NULL;
    skm_session_id_t session;
    pthread_t threads[THREADS];
    stress_arg_t args[THREADS];
    uint64_t *handles;
    skm_statistics_t stats;
    size_t total = (size_t)THREADS * CYCLES;
    unsigned thread;
    size_t index;
    unsigned failures = 0;

    skm_config_default(&config);
    config.max_sessions = 16;
    config.max_keys = 1024;
    if (skm_create(&config, &manager) != SKM_OK)
        return 2;
    if (skm_session_open(manager, &session) != SKM_OK)
        return 2;

    handles = calloc(total, sizeof(*handles));
    if (handles == NULL)
        return 2;

    for (thread = 0; thread < THREADS; thread++) {
        args[thread].manager = manager;
        args[thread].session = session;
        args[thread].thread_id = thread;
        args[thread].handles = handles;
        args[thread].failures = 0;
        if (pthread_create(&threads[thread], NULL, stress_worker,
                           &args[thread]) != 0)
            return 2;
    }
    for (thread = 0; thread < THREADS; thread++) {
        pthread_join(threads[thread], NULL);
        failures += args[thread].failures;
    }

    qsort(handles, total, sizeof(*handles), compare_u64);
    for (index = 1; index < total; index++) {
        if (handles[index] == handles[index - 1]) {
            printf("DUPLICATE_HANDLE at %zu: %016llx\n", index,
                   (unsigned long long)handles[index]);
            failures++;
            break;
        }
    }

    skm_get_statistics(manager, &stats);
    printf("stress total=%zu failures=%u allocated=%llu released=%llu "
           "active_keys=%u rejected=%llu\n", total, failures,
           (unsigned long long)stats.keys_allocated,
           (unsigned long long)stats.keys_released, stats.active_keys,
           (unsigned long long)(stats.rejected_bad_session +
                               stats.rejected_bad_handle +
                               stats.rejected_stale_handle +
                               stats.rejected_duplicate_key_release +
                               stats.rejected_key_limit));

    free(handles);
    skm_session_close(manager, session);
    skm_destroy(manager);
    if (failures != 0) {
        printf("STRESS_FAIL failures=%u\n", failures);
        return 1;
    }
    printf("STRESS_PASS threads=%u cycles=%u handles=%zu\n",
           THREADS, CYCLES, total);
    return 0;
}
