# Release notes

Every release is tagged `vX.Y.Z` and must ship hand-written notes in
`docs/releases/vX.Y.Z.md`, committed before the tag is created. The
release workflow uses that file as the GitHub release body and refuses
to publish a tag whose notes file is missing (AGENTS.md §4.7).

Notes are English and cover:

- a short summary of the release;
- user-visible changes, grouped as `Added`, `Fixed` and `Changed`;
- security impact;
- upgrade notes;
- known issues.
