# VGate Server 的 XHTTP 上传队列竞态修复方案

已在 Server 的 [XHTTP 适配器](../transport/xhttp/transport.go) 接入本地监听器。Xray-core 保持 v1.260327.0，Reality 保持 9234c772ba8f。Manager、数据库和客户端配置无需迁移。

## 回移边界

- [hub.go 和 connection.go](../transport/xhttp/internal/splithttp/) 源自 [Xray-core v1.260327.0](https://github.com/XTLS/Xray-core/tree/v1.260327.0/transport/internet/splithttp)。去掉重复的全局监听器注册，继续使用原版配置、填充、TLS 和 Reality。保留上游 MPL-2.0 许可证。
- [upload_queue.go](../transport/xhttp/internal/splithttp/upload_queue.go) 回移自 [676eaf66f8f0](https://github.com/XTLS/Xray-core/blob/676eaf66f8f0/transport/internet/splithttp/upload_queue.go)。在此基础上优先检查关闭状态，并处理等待缺包时收到流式读取器的情况。
- 参考 [上游 #7579](https://github.com/XTLS/Xray-core/pull/7579) 限制同一会话的下行读取者。此处由首个成功停止过期定时器的请求取得所有权。重复请求返回 HTTP 409，不影响已有连接。过期和正常断开均按会话实例删除。
- 以上代码仅在 VGate 的 XHTTP 监听入口生效。普通 Go 构建和 Docker 构建使用相同源码，无需外部 fork 或修改模块缓存。后续更新 Xray 时需比对该目录与上游的变更。官方依赖同时通过下述回归与客户端兼容性验证后，可切回官方监听器并移除本地副本。

## 证据与范围

本机已有的 Server 全量竞态报告记录到两条同时执行的路径。

| 路径 | 位置 | 行为 |
|---|---|---|
| HTTP 请求结束 | Xray splithttp/hub.go:404 → connection.go:31 → upload_queue.go:64 | Close 写入 closed |
| VLESS 上行转发 | [handler.go:270](../proxy/vless/handler.go#L270) → [traffic.go:44](../proxy/vless/traffic.go#L44) → upload_queue.go:90 | Read 读取 closed |

当前版本的 writeCloseMutex 只保护 Push 和 Close。Read 无锁读取 closed，reader 的发布与回收也缺少统一同步。runtime.Gosched 无法保证先后顺序。另一个需要覆盖的边界是队列已满时 Push 持锁等待发送，Close 可能无法取得同一把锁。

上游的[上传队列实现](https://github.com/XTLS/Xray-core/blob/main/transport/internet/splithttp/upload_queue.go)使用独立关闭信号与原子 reader。另一个[已合并的修复 #7579](https://github.com/XTLS/Xray-core/pull/7579)限制同一会话的并发下行读取者，保护重排序堆。后者是独立的预防性修复，单独移植不能解决本次报告。实施时记录所选源提交的完整 SHA，逐项比对当前版本的 hub、queue 和测试。

## 关闭与并发约定

队列仅允许一个下行消费者维护乱序堆。流式 reader 通过原子指针发布。Close 广播关闭信号，保留数据通道，唤醒等待发送、首次收包和缺包重排的操作。底层流式上传由 HTTP handler 退出时释放请求体。已受理的操作可能与关闭同时完成，关闭后新写入返回错误，新读取返回 EOF。

## 验收

| 测试范围 | 必须满足的结果 |
|---|---|
| 空队列读取、乱序缺包、队列满时关闭 | 等待者在测试超时前全部退出，无死锁或向关闭通道发送 |
| 流式 reader 注册前后关闭、重复关闭 | 底层请求正常退出，无重复释放、遗留会话或 goroutine |
| 重复下行读取者 | 第二个请求被拒绝，原连接继续回显，重排序堆只有一个所有者 |
| packet-up、stream-up、stream-one | 正常字节完全一致，覆盖短读、乱序、取消、断连和重连 |
| VGate 集成 | 上下行计数符合已转发数据，正常关闭后连接注销，WS、TCP、Vision 回归通过 |
| 客户端兼容 | 使用现网支持的 sing-box、mihomo 和 Xray 客户端分别验证 Reality 握手与数据转发，记录版本 |

在 backend/server 目录运行下列命令。本地队列和会话测试已包含在 ./... 中。现有集成测试启动长驻监听器，重复测试使用独立进程，后续为测试增加显式清理。

```sh
set -eu
go list -m -json github.com/xtls/xray-core github.com/xtls/reality
go test -race -count=50 -timeout=10m ./transport/xhttp/internal/splithttp -run 'UploadQueue|DuplicateGET'
out=$(mktemp -d)
go test -race -c -o "$out/vless.test" ./proxy/vless
for i in $(seq 1 20); do
  "$out/vless.test" -test.timeout=60s -test.run '^TestVLESSOverXHTTP$'
done
go test -race -count=1 ./...
go test ./...
go vet ./...
GOWORK=off go build -mod=readonly -o "$out/vgate" .
```

新增单测名称使用 TestUploadQueue 或 TestDuplicateGET 前缀。检查实际执行的测试列表，零匹配不算通过。最终在无临时工作区、干净模块缓存的 CI 中复跑，并验证 Docker 镜像及发布二进制。任一竞态报告、超时、字节不一致或兼容性退化都阻止发布。

## 灰度与回滚

先保存旧镜像摘要和配置，在单台低流量 XHTTP 节点灰度，覆盖一个业务高峰。对比相近负载下的连接失败率、首字节延迟、吞吐量、活跃会话、goroutine 和内存回落情况。出现 panic、连接无法释放、持续异常增长或客户端握手退化时停止扩容，移走新流量，排空连接后按旧摘要回滚。回滚会恢复已知竞态，受影响节点应继续限流或暂时退出 XHTTP 服务，保留脱敏日志用于复查。
