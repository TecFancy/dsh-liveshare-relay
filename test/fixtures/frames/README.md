# Frame test vectors

The 11 JSON files under `v1/` are copied verbatim from the DeepSeek Harness repository:

- Repository: `https://github.com/deepseek-ai/deepseek-harness`
- Path: `packages/experimental/liveshare-protocol/tests/frames/v1/`
- Tag: `dsh-v0.2.2-rc.2`
- Commit: `ddac96760b6edf8fa0fe17cbdcf0b512f4c12b2c`
- License: MIT

They are the authoritative record of the LiveShare wire format. `test/frames.test.ts` asserts that
the official parsers accept every one of them, and that malformed variants are rejected.

Do not edit these files. If the upstream vectors change, re-copy them and update the commit above.
