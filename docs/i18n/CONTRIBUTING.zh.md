# 为 xqlmap 贡献代码

<p align="center">
  <a href="../../CONTRIBUTING.md">English</a> ·
  <a href="CONTRIBUTING.id.md">Bahasa Indonesia</a> ·
  <a href="CONTRIBUTING.zh.md">中文</a>
</p>

感谢你的到来。本文档的目标是：第一次贡献的人不需要先提问就能提交改动。如果
哪里看不明白，那是文档的 bug，请开一个带 `documentation` 标签的 issue。

> **范围提醒。** xqlmap 是攻击性测试工具。所有贡献都必须假设它只用于自己拥有、
> 或已获得书面授权的系统。任何让工具更容易指向他人主机的改动都不会被接受。

---

## 1. 五种贡献方式（挑最简单的）

| 你想…… | 就这么做 |
| --- | --- |
| 报告故障 | 开 **Bug report** issue（支持三种语言） |
| 请求新功能 | 开 **Feature request** issue |
| 问「怎么用」 | 到 **Discussion**（Q&A）提问，不要开 issue |
| 分享跑通的配置 | 写进 `docs/` 然后发 PR |
| 修代码 | 找 `good first issue` / `help wanted` 标签 |

你不需要是 Go 或 Rust 专家。文档、翻译、用于测试的靶场（`internal/testserver/`
里的脆弱示例应用）以及 issue 分类，都是实打实的贡献。

---

## 2. 五分钟上手

需要：**Go 1.24+**、**Rust 1.85+**（stable）、C 工具链，以及 `make`。

```bash
git clone https://github.com/XbibzOfficial777/sqlmap-hybird.git
cd sqlmap-hybird

make kernel        # 构建 Rust kernel 静态库（cgo 会链接它）
make build         # 产出 ./bin/xqlmap
make test          # go test ./... 加上 cargo test
./bin/xqlmap --version
./bin/xqlmap --selftest
```

如果你的平台无法构建 Rust kernel，加上 `-tags nocgo` 仍然可以编译，但检测能力
会下降。CI 两条路径都会跑；你的 PR 不能破坏其中任何一条。

### 日常命令

```bash
go test ./...                                   # 单元测试
go test -tags integration ./internal/scan/      # 对本地测试服务器跑完整流水线
cargo test --manifest-path kernel/Cargo.toml    # kernel 测试
cargo fmt --manifest-path kernel/Cargo.toml     # 格式化 Rust
go run ./scripts/gocheck                        # CI 执行的结构检查
python3 scripts/gen-parity-doc.py --check       # PARITY.md 必须与旗标表一致
```

推之前按 CI 的顺序跑一遍：

```bash
gofmt -l . | tee /dev/stderr | wc -l          # 必须输出 0
go vet ./... && go run ./scripts/gocheck
go test ./...
go test -tags integration ./internal/scan/ -timeout 10m
./scripts/check-repo-hygiene.sh
```

---

## 3. 代码在哪

```
cmd/xqlmap/          入口、退出码、信号处理
internal/cli/        旗标表（flags_gen.go）、Options、策略、校验
internal/detect/     各技术引擎：boolean、error、union、stacked、time、inline
internal/enum/       枚举与导出启发式
internal/payload/    payload 构造、编码、tamper 包装
internal/httpx/      HTTP 客户端、代理、cookie、钩子
internal/osx/        命令执行（受门控，且总会清理）
internal/sqlo/       语句级操作（--sql-query、元数据、导出）
internal/shell/      上层所有模块共用的语句通道
internal/scan/       把一切串起来的流水线
internal/testserver/ 集成测试使用的故意脆弱靶场
kernel/              Rust：tamper、盲注推断、WAF 指纹、SQL 前端
scripts/             生成器与 CI 检查
```

动 `detect`/`shell` 之前请先读 `ARCHITECTURE.md`；分层是有意设计的，测试也依赖它。

---

## 4. 新增旗标（对等性承诺）

`PARITY.md` 声称每个 sqlmap 参数都被接受**且已接通**。这个声明只有靠机械生成才
有意义，所以表是生成的，不是手写的。

1. 从上游重新生成：
   ```bash
   python3 scripts/gen-flags.py /path/to/sqlmap-xbibz
   ```
2. 给它真正的行为。只在 `flags_gen.go` 里加一条并标 `done`、却没有执行路径的，
   不会被接受 —— 这是我们执行最严格的一条规则，因为正是这条规则让声明保持诚实。
3. 接通它（通常是 `internal/cli/options.go` 加上拥有该行为的包），如果是顶层动作
   就从 `internal/scan/runner.go` 或 `cmd/xqlmap/main.go` 调用。
4. 加上一个「行为消失就会失败」的测试。
5. `python3 scripts/gen-parity-doc.py` —— 状态不允许倒退。

拼写很重要：`--gpage`、`--har`、`--hex`、`--force-ssl` 是上游拼写，必须按文档原样
接受。别名放在 `internal/cli/options.go`。

---

## 5. 代码规范

- **注释解释「为什么」，不是「是什么」。** 复述代码的注释是噪音；记录取舍或
  守卫原因的注释才是我们要的。
- **要大声失败。** 接受了却悄悄忽略的旗标，比直接报错更糟。返回的错误里要带上
  旗标名。
- **新增依赖必须在 PR 描述里给理由。** 我们有意只交付静态二进制和很小的供应链。
- **测试是改动的一部分。** 没有测试的行为，就是迟早会回归的行为。
- **错误字符串**全小写、结尾不加句号、以旗标或包名开头（`"--tmp-dir: ..."`）。
- **退出码是 API。** `0` 干净、`1` 有发现、`2` 用法错误、`3` 运行时失败。永不挪用。

### 提交信息

祈使句、带作用域：

```
detect: error 引擎确认后跳过 UNION 探测
cli: 接受文档中的 --gpage 拼写
kernel: 让盲注 sleep 受剩余时间预算限制
```

一次提交一个逻辑改动。如果 PR 改变了行为，在描述里说明用户会注意到什么。

---

## 6. Pull Request

开 PR 之前：

- [ ] `gofmt`、`go vet`、`gocheck`、`cargo fmt`、`cargo clippy -D warnings` 全干净
- [ ] `go test ./...` 与 `go test -tags integration ./internal/scan/` 通过
- [ ] 新行为有测试，且去掉改动就会失败
- [ ] 若涉及旗标：`PARITY.md` 已重新生成，且状态没有倒退
- [ ] 标题说清改了什么；描述说清为什么

PR 模板会用三种语言列出同一份清单 —— 用你最顺手的语言填即可。英文、印尼文、
中文的 review 都可以。

**响应承诺。** 这是个小项目，一般 72 小时内会有第一次人工回复。如果 PR 一周以上
CI 全绿却没人看，在评论里 `@XbibzOfficial777` 提醒一下 —— 那是提醒，不是失礼。

### 容易合并的 PR 长什么样

- 小而聚焦。
- bug 附上复现步骤，或在 diff 里带上一个会失败的测试。
- 不要在无关文件里制造格式噪音。
- 请人 review 之前 CI 已经是绿的。

---

## 7. 属于安全漏洞的 bug

这类**不要**开公开 issue，按 `SECURITY.md` 私下报告。包括：能让工具把流量发到目标
以外主机的方法、通过旗标值注入请求、以及任何可能把一个用户会话数据泄漏到另一次
运行里的问题。

普通 bug —— 崩溃、结果错误、旗标不生效 —— 走公开追踪器。

---

## 8. 翻译政策

README、CONTRIBUTING、CODE_OF_CONDUCT、issue 表单与 PR 模板均有**英文（基准）、
Bahasa Indonesia、中文**版本。如有冲突以英文为准；请修翻译而不是改英文，除非确实
是英文写错了。机器翻译可以作为起点，但译文与代码同一标准：错了就是 bug。

---

## 9. 致谢

每个 PR 被合并的人都会出现在该版本的发布说明里。没有 CLA。贡献即表示你同意自己的
成果以 GPL-2.0 授权，与项目同一许可证。

真心感谢。每一个测试、每一份翻译、每一条可复现的 bug 报告，都让这个工具更值得使用。
