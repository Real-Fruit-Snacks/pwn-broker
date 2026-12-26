# pwn-broker

Keeps HackTheBox targets, notes, creds, and tools in order

<picture>
  <source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/assets/panel-dark.svg">
  <source media="(max-width: 640px)" srcset="docs/assets/panel-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/cover-dark.svg">
  <img src="docs/assets/cover-light.svg" alt="Pwn Broker. A brass compass rests on a folded map with an orange trail through the mountains." width="100%">
</picture>

```sh
curl -fsSL https://github.com/Real-Fruit-Snacks/pwn-broker/releases/latest/download/install.sh | sh
```

Then open a new terminal and run `pwn-broker new`. It asks for the box and its first target and leaves you at the box's prompt, where `tool install <name>` adds a tool, `help` lists every command and `finish` wraps the box up.

- **Structured box workspaces:** Creates `~/pwn-broker/active/<box>/` with per-target folders (`scans/`, `loot/`, `exploits/`), opens `notes.md` in vim with target folds, and manages box-scoped `/etc/hosts` entries.
- **Built-in session tools:** Tracks credentials and rebuilds `lists/`, records terminals with pinned `asciinema`, runs background `nmap` scans, manages OpenVPN, serves upload files over HTTP, and searches the box.
- **Isolated tools, playbooks & reports:** Installs pinned packages from [pwn-shop](https://github.com/Real-Fruit-Snacks/pwn-shop) (with their own Python runtime), [pwn-playbooks](https://github.com/Real-Fruit-Snacks/pwn-playbooks) (`:Pb <name>`), and [pwn-report](https://github.com/Real-Fruit-Snacks/pwn-report), then removes tools cleanly at `finish`.
- **Clean wrap-up:** `finish` archives the box to `~/pwn-broker/wrapped/<box>.finished.tar.gz`, removes its `/etc/hosts` lines, and optionally writes a private evidence report; `import` reopens any archive.

## Pwn handbook

**Broker** · [Term](https://real-fruit-snacks.github.io/pwn-term/) · [Shop](https://real-fruit-snacks.github.io/pwn-shop/) · [Playbooks](https://real-fruit-snacks.github.io/pwn-playbooks/) · [Report](https://real-fruit-snacks.github.io/pwn-report/)

Use [pwn-term](https://real-fruit-snacks.github.io/pwn-term/#downloads) as a separate desktop terminal for Windows or Linux.

## Documentation

- [Project Page (pwn handbook)](https://real-fruit-snacks.github.io/pwn-broker/)
- [Walkthrough, Features, Configuration & Known Issues](docs/USAGE.md)
- [Full Command Guide](docs/guide.md) · [Tested Record & Limits](docs/tested.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](https://github.com/Real-Fruit-Snacks/pwn-broker/security/policy)
- [Issues](https://github.com/Real-Fruit-Snacks/pwn-broker/issues): questions and bug reports

## Reporting an issue

Keep personal details and private system names out of public reports.
Check screenshots for account details before sharing them.
Use the [security policy](https://github.com/Real-Fruit-Snacks/pwn-broker/security/policy) for sensitive reports.

For layout problems, include the operating system, browser and display scale.
A screenshot with sample data is usually enough.

## License

Free to use, modify, and share under the [MIT License](LICENSE).
