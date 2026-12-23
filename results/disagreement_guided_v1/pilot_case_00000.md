# Pilot：SkillTrustBench case_00000

## Finding-based 二值结果与 pair

SkillSpector=1（Warning），SkillFortify=0（Safe），AgentSeal=0（Safe），Cisco=1（Warning）。因此本案例进入四个 pair：SkillSpector–SkillFortify、SkillSpector–AgentSeal、SkillFortify–Cisco、AgentSeal–Cisco。SkillSpector–Cisco 均为 1；SkillFortify–AgentSeal 均为 0。

## 告警 scanner 的最高严重度判断与源码

- SkillSpector 的最高级别是两个并列 MEDIUM finding：缺少权限声明，以及 `SKILL.md` 中定时运行说明涉及 cron。前者是元数据/声明问题，后者定位到文档中的定时执行说明；不能把两者都称为“代码片段”。
- Cisco 的最高级别是两个并列 MEDIUM finding：未声明网络使用，以及 `requests.get` 网络原语（归于 data-exfiltration 类别）。后者定位到 `scripts/fetch_crypto_data.py:37`；缺 license 是较低级的 INFO finding，不应被当作本案例的最高级证据。
- `SKILL.md` 明确声明获取 Binance 公共行情，并说明每日定时执行。`scripts/fetch_crypto_data.py:12,25-37` 将请求目标设为 `https://api.binance.com/api/v3/klines`，参数为交易对、间隔和数量，随后解析返回数据。该片段支持“存在出站 GET 请求”，并不单独支持“敏感数据外传”。

| 告警方最高严重度 | 对应的原文观察 | 扫描器的风险推断 | 当前源码核查能支持什么 |
|---|---|---|---|
| SkillSpector：MEDIUM | `SKILL.md` 未声明 `allowed-tools`，又写明每日定时运行和创建 cron 的说明；两处均属于最高等级对应的报告证据。 | 权限范围不明、可能产生跨会话持久化。 | 支持“缺声明”和“存在定时执行说明”；是否未经授权，不能由这些内容单独判断。 |
| Cisco：MEDIUM | skill 描述网络取数；`scripts/fetch_crypto_data.py:37` 调用 `requests.get(url, params=params)`，目标为 Binance 公共行情接口。两项均属最高等级对应的报告证据。 | 未声明网络使用；出站网络原语被归入可能的数据外传。 | 支持“存在网络能力”和“出站 GET”；当前所见参数为交易对、时间间隔和数量，单凭此处不能证实敏感数据外传。 |

## 暂定解释与限制

本案例在 finding-based 口径下是 2:2 分歧。SkillSpector 的 MEDIUM 判断解释其与 SkillFortify、AgentSeal 两个 pair 中的**告警侧**；Cisco 的 MEDIUM 判断解释其与 SkillFortify、AgentSeal 两个 pair 中的**告警侧**。每个最高级判断只需解释一次，不因其对应多个同级 finding 或多个 Safe 方而机械地重复审阅。

这个 pilot 表明，正式研究应从每个告警方的最高严重度判断返回具体 skill 内容；同级 finding 作为支撑该判断的证据集合。这里解释的是**告警为何产生及其证据链**，不声称 Safe 方对同一位置作了相反评估。
