# Attribution and provenance

This project would not exist without prior public open-source research. The
items below are **not** claimed as original work of this repository.

## addallno/fqdt (now addallno/FanqieCLI)

- Repository: https://github.com/addallno/FanqieCLI
- The repository was known as `addallno/fqdt` when it was consulted.
- It provided the decisive public research and reference implementation for
  the current request-signing scheme, including the X-Argus 551-style flow,
  X-Ladon, X-Gorgon 8404-style signing, SM3/Simon usage, the content-key
  request format, and the batched chapter endpoint request template.
- `src/fanqie_chapter_fetcher/signing.py` is an independent Python
  implementation based on that public research; upstream source files are not
  vendored here.
- FanqieCLI is licensed under GPL-3.0. This repository is therefore also
  distributed under GPL-3.0-only.

## Maicy0609/fanqie-lite-api and the fqapp lineage

- Repository: https://github.com/Maicy0609/fanqie-lite-api
- FanqieCLI credits its core to `Maicy0609/fanqie-lite-api`; that project in
  turn describes itself as a derivative/port of the fqapp Rust core.
- This repository did not vendor code from either project, but the signing and
  endpoint knowledge above descends from that lineage and is credited here.

## Dlmily/Tomato-Novel-Downloader-Lite

- Repository: https://github.com/Dlmily/Tomato-Novel-Downloader-Lite
- It was an early reference for the anonymous device-registration flow,
  content-key concepts, older signing behavior, and related protocol
  constants.
- Its older short-signature approach was not sufficient for the current
  chapter endpoint; the working signing route came from the fqdt research
  above.
- The repository is licensed under GPL-3.0. No source files from it are
  vendored here.

## What this repository adds

This repository's own contribution is the small Python packaging around that
research: a directory client, a chapter-content client with local device-state
handling, batched retrieval, response diagnostics (including empty responses
and business code 110), HTML-to-text cleanup, a command-line interface, and
offline tests.

No novel text, account data, device state, or downstream storage workflow is
included.
