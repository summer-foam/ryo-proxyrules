# Ryo Proxy Rules

为 FlClash / Mihomo 生成国内直连、海外代理和应用分流规则。每日北京时间 04:00 自动构建，也可在 **Actions → Build and publish Mihomo rules → Run workflow** 手动运行。

- [订阅规则模板](https://raw.githubusercontent.com/summer-foam/ryo-proxyrules/release/sub-clash-rules.yaml)
- [构建清单与审计记录](https://raw.githubusercontent.com/summer-foam/ryo-proxyrules/release/manifest.json)
- [发布分支](https://github.com/summer-foam/ryo-proxyrules/tree/release)

模板由 3x-ui 与订阅节点组合使用。将 `settings.subClashRules` 设为模板 URL，并按需启用 `subClashRemoteDNS`。在 FlClash 保持默认「覆写 DNS」时，国内域名仍由置顶直连覆盖集和 CN 直连规则处理。关闭该开关可使用订阅中的 fake-ip DNS 配置。规则提供器通过 `Proxies` 下载。

## 本地构建

安装 Python 3.12+ 及 `requirements.txt`，并从 [Mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34) 取得与平台匹配的二进制文件并核对校验值。

```sh
python -m pip install -r requirements.txt
python scripts/build.py --mihomo /path/to/mihomo
python scripts/generate_sub_template.py
```

构建产物在 `dist/`。传入 `--baseline` 可与上一次发布比较。核心规则集超出 ±30% 或跌破各自安全下限时，构建失败。发布前会校验所有 MRS、订阅模板和核心路由。公开仓库连续 60 天无活动时，GitHub 可能停用计划任务。可在 Actions 中重新启用并手动触发。手动触发时可勾选 `reset_baseline` 跳过一次 ±30% 基线波动校验以刷新发布基线。

`sources.yaml` 声明每个源的解析格式和上游路径。`custom/` 提供额外的域名、IP、内联规则以及排除列表。审计记录应用集合与 CN 的重叠。前置服务父域覆盖 CN 直连子域时（不含同根重叠下的冗余子域，且排除 `ai`、`telegram`），构建会在安全上限内自动将其提升至 `cn-override` 并记录于构建清单，未覆盖的交集仍会触发失败。其他交集按规则顺序处理。VPSDance 仅订阅编程、模型及 Google AI 媒体细分源，并通过 `exclude_suffixes` 自动剔除 `.cn` 域名（记录于构建清单）；其余 AI 源与自定义规则中出现的 `.cn` 及被禁的宽泛后缀仍会触发失败。

## 上游与许可证

- [Sukka's Ruleset](https://ruleset.skk.moe/) / [源码](https://github.com/SukkaW/Surge) 使用 **GNU Affero General Public License v3.0（AGPL-3.0）**。本仓库发布的 Sukka 衍生数据保留其 AGPL-3.0 声明。对应构建脚本和明确列出的来源可在本仓库主分支获取，参见 [AGPL-3.0 全文](https://www.gnu.org/licenses/agpl-3.0.html)。
- 感谢 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)、[DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata) 和 [VPSDance/ai-proxy-rules](https://github.com/VPSDance/ai-proxy-rules) 提供规则及分类数据。各上游规则适用各自的许可证。
