# JS Titan

End-to-end JavaScript reconnaissance for **authorized** web security testing.

JS Titan downloads, spiders and collects a site's JavaScript, then extracts its
attack surface: API endpoints, URL paths, client-side routes, request parameters,
hard-coded secrets and high-entropy keys, dangerous client-side sink functions
(DOM XSS, CSPT, `postMessage`, prototype pollution), admin/internal surface,
feature flags, interesting comments, the technology/framework fingerprint, and
vulnerable third-party libraries — with ready-to-run `curl` commands for the APIs
it finds and a written report.

It is packaged as a [Claude Code](https://code.claude.com) skill (see `SKILL.md`),
but the `scripts/` are plain Python/Node and run standalone.

## Layout

| Path | What it is |
|------|------------|
| `SKILL.md` | Skill instructions and workflow |
| `scripts/` | Collection, beautify, spider/intercept, `webcrack` runner, report builder |
| `references/` | Browser notes, client-side hitlist, tool notes |
| `node/` | Node project for the `webcrack` deobfuscation step |

## Setup

```bash
cd node && npm install        # node_modules is gitignored; restore it here
python3 scripts/setup.py      # check Python deps
```

## Authorized use only

This is a dual-use security tool. Use it **only** against systems you own or are
explicitly authorized in writing to test (a signed engagement, a bug-bounty scope,
or your own lab). You are responsible for staying within scope and applicable law.

## License

[MIT](LICENSE)
