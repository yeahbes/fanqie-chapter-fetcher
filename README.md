# fanqie-chapter-fetcher

一个小型 Python 工具，用于获取番茄小说的章节目录和章节正文，方便 agent 或其他程序调用。它不包含任何具体书籍、账号或阅读记录。

## 功能

- 按书籍 ID 获取章节目录，并按平台的真实章节顺序排序。
- 按目录位置批量获取章节正文。
- 按章节 `item_id` 直接获取正文。
- 本地保存匿名设备状态，避免每次运行都重新注册。
- 对空响应、非 JSON 响应和业务错误码（包括 `code=110`）给出明确诊断。
- 提供 Python API 和命令行接口，输出 JSON，方便 agent 或其他程序调用。

## 安装

需要 Python 3.10 或更高版本。

```bash
git clone https://github.com/yeahbes/fanqie-chapter-fetcher.git
cd fanqie-chapter-fetcher
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

Windows PowerShell 激活虚拟环境：

```powershell
.venv\Scripts\Activate.ps1
pip install -e .
```

## 命令行用法

获取目录：

```bash
fanqie-chapter-fetcher directory <book_id>
```

获取目录中的第 1 章：

```bash
fanqie-chapter-fetcher fetch <book_id> --start 1 --count 1
```

获取连续多章：

```bash
fanqie-chapter-fetcher fetch <book_id> --start 101 --count 10
```

已知章节 `item_id` 时直接获取：

```bash
fanqie-chapter-fetcher fetch-items <item_id> [<item_id> ...]
```

输出为 JSON。`fetch` 的每一项包含目录元数据和 `content` 正文。

## Python API

```python
from fanqie_chapter_fetcher import FanqieChapterClient, fetch_directory

directory = fetch_directory("<book_id>")
first = directory[0]

client = FanqieChapterClient()
chapters = client.fetch_chapters([first["item_id"]])
print(chapters[first["item_id"]]["title"])
print(chapters[first["item_id"]]["content"])
```

## 本地状态

首次获取正文时，工具会注册一个匿名设备并申请内容 key。状态默认保存在：

```text
~/.cache/fanqie-chapter-fetcher/device.json
```

也可以通过 `--state-file` 或 `FanqieChapterClient(state_file=...)` 指定位置。

状态文件包含设备标识和内容 key，请把它当作本地凭据对待：不要提交到 Git，不要分享给他人。本仓库的 `.gitignore` 已排除常见的状态文件名，但仍请自行检查。

## 请求节奏与失败处理

- 每批最多请求 25 章，批次之间间隔约 1 秒。
- 工具不会并发加速，也不会通过轮换身份或 IP 躲避平台风控。
- 如果服务端返回空响应或 `code=110`，工具会报告诊断信息并停止本次请求。稍后再试通常比高频重试更合适。
- 平台接口和签名算法可能随时变化，届时工具可能失效，需要更新实现。

## 使用边界

请只获取你有权访问的内容，并遵守平台条款、版权规则和当地法律。本项目不登录账号，不提供付费内容绕过、账号共享或风控规避功能，也不包含或分发任何小说正文。

## 来源与致谢

本项目不是从零发现番茄接口协议的。请求签名和关键端点研究主要来自公开开源项目：

- [addallno/FanqieCLI](https://github.com/addallno/FanqieCLI)（咨询时名为 `addallno/fqdt`）
- [Maicy0609/fanqie-lite-api](https://github.com/Maicy0609/fanqie-lite-api) 及 fqapp 上游
- [Dlmily/Tomato-Novel-Downloader-Lite](https://github.com/Dlmily/Tomato-Novel-Downloader-Lite)

具体哪些知识来自哪个项目，见 [NOTICE.md](NOTICE.md)。本仓库没有打包这些项目的源码文件；Python 实现是基于其公开研究独立编写的。

## 许可

GPL-3.0-only，见 [LICENSE](LICENSE)。
