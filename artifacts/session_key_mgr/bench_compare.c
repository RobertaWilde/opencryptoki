#define _POSIX_C_SOURCE 200809L

#include "session_key_mgr.h"

#include <pthread.h>
#include <pkcs11types.h>
#include "local_types.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define BATCH 4096u
#define WARMUP_ROUNDS 31u
#define MEASURE_ROUNDS 201u
#define PERFORMANCE_LIMIT 1.05

/* Required by usr/lib/common/btree.c's tracing macros on failure paths. */
void ock_traceit(int level, const char *file, int line,
                 const char *stdll_name, const char *fmt, ...)
{
    (void)level;
    (void)file;
    (void)line;
    (void)stdll_name;
    (void)fmt;
}

static uint64_t now_nanoseconds(void)
{
    struct timespec timestamp;
    clock_gettime(CLOCK_MONOTONIC, &timestamp);
    return (uint64_t)timestamp.tv_sec * 1000000000ULL +
           (uint64_t)timestamp.tv_nsec;
}

static int compare_double(const void *left, const void *right)
{
    double a = *(const double *)left;
    double b = *(const double *)right;
    return (a > b) - (a < b);
}

static double median_double(double *samples, size_t count)
{
    qsort(samples, count, sizeof(samples[0]), compare_double);
    if (count % 2u != 0u)
        return samples[count / 2u];
    return (samples[count / 2u - 1u] + samples[count / 2u]) / 2.0;
}

static double best_double(const double *samples, size_t count)
{
    size_t index;
    double result = samples[0];
    for (index = 1; index < count; index++) {
        if (samples[index] < result)
            result = samples[index];
    }
    return result;
}

static int run_candidate_batch(skm_manager_t *manager,
                               skm_session_id_t session,
                               skm_key_handle_t *handles)
{
    uint32_t index;
    for (index = 0; index < BATCH; index++) {
        if (skm_key_acquire(manager, session, NULL, &handles[index]) != SKM_OK)
            return -1;
    }
    return 0;
}

static void drain_candidate_batch(skm_manager_t *manager,
                                 const skm_key_handle_t *handles)
{
    uint32_t index;
    for (index = 0; index < BATCH; index++)
        (void)skm_key_release(manager, handles[index]);
}

static int run_btree_batch(struct btree *tree,
                           struct bt_ref_hdr *values,
                           unsigned long *handles)
{
    uint32_t index;
    for (index = 0; index < BATCH; index++) {
        handles[index] = bt_node_add(tree, &values[index]);
        if (handles[index] == 0u)
            return -1;
    }
    return 0;
}

static void drain_btree_batch(struct btree *tree,
                              const unsigned long *handles)
{
    uint32_t index;
    for (index = 0; index < BATCH; index++)
        bt_node_free(tree, handles[index], 0);
}

int main(void)
{
    skm_config_t config;
    skm_manager_t *manager = NULL;
    skm_session_id_t session;
    struct btree tree;
    struct bt_ref_hdr tree_values[BATCH];
    skm_key_handle_t candidate_handles[BATCH];
    unsigned long btree_handles[BATCH];
    double candidate_samples[MEASURE_ROUNDS];
    double btree_samples[MEASURE_ROUNDS];
    uint64_t sink = 0;
    uint32_t round;
    uint32_t index;
    double candidate_median;
    double btree_median;
    double candidate_best;
    double btree_best;
    double ratio;

    skm_config_default(&config);
    config.max_sessions = 8;
    config.max_keys = BATCH;
    if (skm_create(&config, &manager) != SKM_OK ||
        skm_session_open(manager, &session) != SKM_OK) {
        printf("COMPARE_SETUP_FAIL candidate\n");
        return 2;
    }

    if (bt_init(&tree, NULL) != 0) {
        printf("COMPARE_SETUP_FAIL btree\n");
        skm_destroy(manager);
        return 2;
    }

    for (round = 0; round < WARMUP_ROUNDS; round++) {
        if (run_candidate_batch(manager, session, candidate_handles) != 0)
            return 2;
        drain_candidate_batch(manager, candidate_handles);

        if (run_btree_batch(&tree, tree_values, btree_handles) != 0)
            return 2;
        drain_btree_batch(&tree, btree_handles);
    }

    for (round = 0; round < MEASURE_ROUNDS; round++) {
        uint64_t start;
        uint64_t end;

        if ((round & 1u) == 0u) {
            start = now_nanoseconds();
            if (run_candidate_batch(manager, session, candidate_handles) != 0)
                return 2;
            end = now_nanoseconds();
            candidate_samples[round] =
                (double)(end - start) / (double)BATCH;
            drain_candidate_batch(manager, candidate_handles);

            start = now_nanoseconds();
            if (run_btree_batch(&tree, tree_values, btree_handles) != 0)
                return 2;
            end = now_nanoseconds();
            btree_samples[round] = (double)(end - start) / (double)BATCH;
            drain_btree_batch(&tree, btree_handles);
        } else {
            start = now_nanoseconds();
            if (run_btree_batch(&tree, tree_values, btree_handles) != 0)
                return 2;
            end = now_nanoseconds();
            btree_samples[round] = (double)(end - start) / (double)BATCH;
            drain_btree_batch(&tree, btree_handles);

            start = now_nanoseconds();
            if (run_candidate_batch(manager, session, candidate_handles) != 0)
                return 2;
            end = now_nanoseconds();
            candidate_samples[round] =
                (double)(end - start) / (double)BATCH;
            drain_candidate_batch(manager, candidate_handles);
        }

        sink += candidate_handles[0] + (uint64_t)btree_handles[0];
        for (index = 0; index < BATCH; index++)
            sink += (uint64_t)candidate_handles[index] ^
                    (uint64_t)btree_handles[index];
    }

    candidate_median = median_double(candidate_samples, MEASURE_ROUNDS);
    btree_median = median_double(btree_samples, MEASURE_ROUNDS);
    candidate_best = best_double(candidate_samples, MEASURE_ROUNDS);
    btree_best = best_double(btree_samples, MEASURE_ROUNDS);
    ratio = candidate_median / btree_median;

    printf("SKM_BENCH_COMPARE batch=%u rounds=%u\n", BATCH, MEASURE_ROUNDS);
    printf("SKM_BENCH_CANDIDATE_MEDIAN_NS=%.3f best=%.3f\n",
           candidate_median, candidate_best);
    printf("SKM_BENCH_BTREE_MEDIAN_NS=%.3f best=%.3f\n",
           btree_median, btree_best);
    printf("SKM_BENCH_RATIO=%.4f limit=%.2f\n", ratio, PERFORMANCE_LIMIT);
    printf("SKM_BENCH_CHECKSUM=%llu\n", (unsigned long long)sink);

    bt_destroy(&tree);
    (void)skm_session_close(manager, session);
    (void)skm_destroy(manager);

    if (ratio > PERFORMANCE_LIMIT) {
        printf("SKM_BENCH_FAIL ratio exceeds 1.05x of repository btree path\n");
        return 1;
    }
    printf("SKM_BENCH_PASS candidate acquisition overhead <= 1.05x\n");
    return 0;
}
