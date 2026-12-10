# Session Key Manager

面向硬件密码服务的 C99/POSIX 会话密钥句柄管理组件。组件提供“会话表 + 密钥租约表”
两层固定容量模型，用互斥锁、空闲栈和“槽位 + 代际号”不透明句柄，消除并发申请、
重复释放和会话失效后的句柄碰撞。

核心代码不依赖 OpenCryptoKi、PKCS#11 或任何仓库内部头文件；密码服务可直接编译
`session_key_mgr.c`，链接 `-lpthread`。

## 交付文件

- `session_key_mgr.h`：公共 API、配置、状态码和统计结构。
- `session_key_mgr.c`：固定容量表、代际句柄、生命周期、统计和清理回调。
- `test_session_key_mgr.c`：功能、异常输入、并发和容量验收测试。
- `stress_session_key_mgr.c`：64 线程 × 2000 次、共 128000 个句柄的唯一性压力测试。
- `example_crypto_service.c`：密码服务接入形态示例，包含模拟 HSM 加密和清理回调。
- `bench_compare.c`：与仓库现有 `usr/lib/common/btree.c` 句柄分配路径的性能对照。
- `bench_stubs/mechtable-gen.h`：编译仓库 btree 基准所需的最小桩。
- `Makefile`：构建、测试、Sanitizer、压力、示例、基准和静态分析目标。
- `run_acceptance.sh`：一键执行全部验收并写入 `verify/`。
- `verify/`：本次实际运行日志。

## 句柄唯一性

会话 ID 和密钥句柄都是 64 位值：

- 低 32 位为 `槽位下标 + 1`，因此 `0` 永远是无效标识。
- 高 32 位为该槽位的代际号；槽位每次重新分配时代际号单调递增。
- 表在 `skm_create()` 时一次性分配，之后不增长；空闲槽位由栈管理，申请是 O(1)。
- 释放或失效只把槽位放回空闲栈并清除活动状态；下次申请生成新代际句柄。
- 代际号达到 `UINT32_MAX` 时拒绝继续分配，不回绕、不重用。

因此，在同一个 manager 生命周期内，不同槽位的低位不同；同一槽位的每次 reincarnation
代际不同，所有成功签发的句柄互不重复。旧句柄在槽位复用后会因代际不匹配被拒绝。

## 硬上限

编译期硬限制：

- `SKM_MAX_SESSIONS = 1024`
- `SKM_MAX_KEYS = 4096`

`skm_config_t.max_sessions` 和 `max_keys` 可设置为不超过上述上限的任意正整数；
传 `0` 使用安全默认值（64 个会话、256 个密钥租约）。超过编译期上限的配置直接返回
`SKM_E_INVALID_ARGUMENT`。表数组和空闲栈在创建时一次性分配，耗尽后申请返回
`SKM_E_SESSION_LIMIT` 或 `SKM_E_KEY_LIMIT`，不会动态扩容。

## 主要 API

```c
int skm_config_default(skm_config_t *config);
int skm_create(const skm_config_t *config, skm_manager_t **manager_out);
int skm_destroy(skm_manager_t *manager);

int skm_session_open(skm_manager_t *manager, skm_session_id_t *session_id_out);
int skm_session_close(skm_manager_t *manager, skm_session_id_t session_id);
int skm_session_invalidate(skm_manager_t *manager, skm_session_id_t session_id);

int skm_key_acquire(skm_manager_t *manager,
                    skm_session_id_t session_id,
                    const skm_key_request_t *request,
                    skm_key_handle_t *handle_out);
int skm_key_get(skm_manager_t *manager, skm_key_handle_t handle,
                skm_key_info_t *info_out);
int skm_key_release(skm_manager_t *manager, skm_key_handle_t handle);

int skm_session_copy_keys(skm_manager_t *manager,
                          skm_session_id_t session_id,
                          skm_key_info_t *keys,
                          uint32_t capacity, uint32_t *count_out);
int skm_get_statistics(skm_manager_t *manager, skm_statistics_t *stats_out);
const char *skm_strerror(int status);
```

`skm_key_request_t.hardware_handle` 保存真实 HSM/CCA/ICSF/PKCS#11 密钥对象标识，
`context` 可保存密码服务上下文。`key_cleanup` 回调在管理器锁外执行；每个活动密钥
租约在释放、会话关闭/失效或 manager 销毁时恰好回调一次。

## 接入方式

```c
#include "session_key_mgr.h"

skm_config_t config;
skm_manager_t *manager = NULL;
skm_session_id_t session;
skm_key_handle_t key_handle;
skm_key_request_t request;
skm_key_info_t key_info;

skm_config_default(&config);
config.max_sessions = 256;
config.max_keys = 4096;
config.key_cleanup = hsm_key_cleanup;
config.cleanup_user_data = hsm_context;

if (skm_create(&config, &manager) != SKM_OK)
    return CKR_HOST_MEMORY;
if (skm_session_open(manager, &session) != SKM_OK)
    return CKR_SESSION_HANDLE_INVALID;

memset(&request, 0, sizeof(request));
request.hardware_handle = hsm_key_object;

if (skm_key_acquire(manager, session, &request, &key_handle) != SKM_OK)
    return CKR_DEVICE_MEMORY;
if (skm_key_get(manager, key_handle, &key_info) == SKM_OK)
    hsm_encrypt(key_info.hardware_handle, ...);

skm_key_release(manager, key_handle);
skm_session_close(manager, session);
skm_destroy(manager);
```

完整可运行示例见 `example_crypto_service.c`。

句柄管理器保证表和生命周期层面不发生重复分配或旧句柄复活；密码学上的密文不可关联性
仍要求每次加密使用新鲜 IV/nonce 或一次性密钥。若业务有意长期复用同一把会话密钥，
应持有对应租约并由密码服务保证 HSM operation state 和并发调用语义；需要每次操作独立
句柄时，可在每次密码操作前后调用 `skm_key_acquire()` / `skm_key_release()`。

## 构建与验收

```bash
cd artifacts/session_key_mgr
make test          # 严格 C99 + -Werror 功能/并发测试
make asan          # AddressSanitizer + UndefinedBehaviorSanitizer
make tsan          # ThreadSanitizer 数据竞争检查
make stress        # 128000 个句柄的多线程唯一性压力
make stress-tsan   # 在 TSan 下运行压力测试
make example       # 密码服务接入示例
make bench         # 与仓库 btree 句柄路径的性能门
make analyzer      # GCC -fanalyzer
./run_acceptance.sh # 顺序执行以上全部关键验收并生成 verify/acceptance.log
```

本次在 GCC 15.2.0、Ubuntu 26.04、16 核环境的实测结果：

- 严格 `C99 -Wall -Wextra -Wpedantic -Werror`：`SESSION_KEY_MANAGER_TEST_PASS`。
- ASan/UBSan：通过，无泄漏、无未定义行为报告。
- TSan：功能/并发测试通过，无 data race。
- 压力测试：`128000` 次申请全部成功，排序后无重复句柄，`STRESS_PASS`。
- TSan 压力测试：`128000` 次申请零失败、零竞争。
- 示例：`EXAMPLE_PASS cleanups=2`，两个租约和 IV 均不同。
- 性能门：最后一次全量验收候选中位数 `4.427 ns/op`，仓库 btree 基线
  `6.289 ns/op`，比值 `0.7038 <= 1.05`；额外 5 轮重复最高比值 `0.9028`，仍通过。
- GCC `-fanalyzer`：核心文件编译完成，无分析器告警。
- C++17 调用方通过 `extern "C"` 头文件并链接 C99 对象成功。

完整原始输出位于 `verify/acceptance.log`、`verify/02-functional.log` 至
`verify/08-gcc-analyzer.log`、`verify/stress-tsan.log`、
`verify/benchmark-repeat.log` 和 `verify/cpp-link.log`。

## 需求映射

| 要求 | 实现与验证 |
| --- | --- |
| 单会话句柄不重复 | `test_single_session`：64 个首次句柄 + 释放后 64 个重生句柄，128 个合并排序无重复。 |
| 多会话句柄不重复 | `test_multiple_sessions`：16 个会话各 8 个密钥，128 个全局唯一且绑定关系正确。 |
| 会话/密钥耗尽 | `test_exhaustion`：4 会话、16 密钥达到硬上限后返回 limit；回收后新句柄不同于旧句柄。 |
| 会话失效后不重复 | `test_invalidation_and_forged_ids`：失效 12 个密钥后旧句柄全部拒绝；新会话 5 个句柄与旧 12 个无交集。 |
| 伪造会话标识 | 测试 `0`、`1`、`UINT64_MAX`、随机 64 位值和跨编码槽位值，均返回 `BAD_SESSION`/`STALE_SESSION`，不占用表项。 |
| 伪造/陈旧密钥句柄 | 零值、随机值、容量外槽位和错误代际均安全返回错误，不崩溃。 |
| 重复释放 | 16 线程并发释放同一句柄：恰好 1 次成功、15 次 `DUPLICATE_RELEASE`，清理回调恰好 1 次。 |
| 并发申请不竞争、不重复分配 | 互斥锁保护栈和代际迁移；32×100 并发租约的 3200 句柄唯一；64 持有者满表后 128 竞争者全部收到 `KEY_LIMIT`；TSan 通过。 |
| 表占用硬上限 | 固定数组 + 固定空闲栈，创建后不增长；配置上限超过编译期最大值直接拒绝。 |
| 拒绝可观测 | 返回明确状态码，并通过 `skm_get_statistics()` 统计各类伪造、陈旧、重复释放和容量拒绝次数。 |
| 申请开销 ≤ 1.05x | `bench_compare.c` 交替测量候选与仓库 `bt_node_add` 路径，中位数比值由程序强制判定。 |

## 性能口径

`bench_compare.c` 每批申请 4096 个句柄，预热 31 轮、测量 201 轮；候选与 btree
交替先后执行以降低调度偏差，输出每申请纳秒数的中位数。基准直接编译
`../../usr/lib/common/btree.c`，该路径是 OpenCryptoKi 现有对象/会话句柄表使用的
二叉树句柄分配实现。不同机器负载下绝对值会变化；在本工作区运行 `make bench` 会
重新计算并在比值超过 `1.05` 时以退出码 1 失败。

## 集成到 Automake

将 `session_key_mgr.c` 加入对应密码服务库的 `_SOURCES`，把本目录加入头文件搜索路径，
并在链接参数中加入 `-lpthread`。组件只使用 C99 和 POSIX pthread，不需要修改
OpenCryptoKi 的全局会话/对象表，可先作为硬件密钥租约层独立部署。
