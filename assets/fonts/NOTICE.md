# Bundled fonts

- `JetBrainsMono-Regular.ttf` — JetBrains Mono, licensed under the SIL Open
  Font License 1.1 (see `JetBrainsMono-OFL.txt`).
- `SourceHanSansSC-Regular.otf` — Source Han Sans SC (思源黑体), licensed
  under the SIL Open Font License 1.1 (see `SourceHanSans-OFL.txt`).

The UI uses "JetBrains Mono" for numbers and Latin text and falls back to
"Source Han Sans SC" for Chinese glyphs. The fonts are embedded as assets,
not Go dependencies; the OFL-1.1 exception is recorded in
`docs/specs/decisions.md`.
