# Cyber Hashira

[Persian Documentation (نسخه فارسی)](README.fa.md)

Cyber Hashira is a modular, offline-first cybersecurity and penetration testing workstation for authorized security assessments, auditing, digital forensics, and defensive engineering.

## Problem Solved

Traditional security toolkits often bundle fragile, monolithic dependencies into a single rigid environment. Cyber Hashira separates 260 security modules behind a standardized Stdio JSON-RPC IPC boundary, enforces target authorization via ScopeGuard, and exposes the same engine across Web, Terminal TUI, and Desktop interfaces with zero telemetry.

## Implemented Features

- **Three User Interfaces**:
  - **Web Dashboard**: Flask + Tailwind CSS + Vanilla JS (`python hashira.py web`)
  - **Terminal TUI**: Zero-dependency ANSI console (`python hashira.py tui`)
  - **Desktop App**: Tauri 2 (Rust) + React 18 + Vite (`python hashira.py desktop` or `Launch-Desktop-App.bat`)
- **260 Certified Modules**: Modular security disciplines (`modules/`, `registry/`) communicating over Stdio JSON-RPC IPC and verified by `tests/test_all_modules_matrix.py`.
- **ScopeGuard & Audit Logging**: Target boundary enforcement and verifiable audit logs (`python hashira.py audit verify`).
- **Reporting Engine**: Secret redaction, deduplication, and export to OASIS SARIF v2.1.0 and HTML/PDF reports (`scripts/reporting_engine.py`).
- **Offline-First & Docker-Ready**: Runs completely offline with `Dockerfile` and `docker-compose.yml`, plus Windows installer/uninstaller batch scripts (`Install-Cyber-Hashira.bat`, `Uninstall-Cyber-Hashira.bat`).

## Installation & Running

### Prebuilt Releases (Recommended for Non-Developers)

Download the latest packaged release and checksums from the [GitHub Releases](https://github.com/VoidStudioos/Cyber-Hashira/releases) page.

### Docker

```bash
docker-compose up -d
```

Open `http://localhost:8080` in your browser.

### From Source

```bash
git clone https://github.com/VoidStudioos/Cyber-Hashira.git
cd Cyber-Hashira
```

On Windows, you can also run `Install-Cyber-Hashira.bat` or `Launch-Desktop-App.bat`.

## Usage

Use the unified launcher `hashira.py`:

```bash
# Web dashboard (default: http://localhost:8080, credentials: admin / hashira-admin)
python hashira.py web
python hashira.py web --host 0.0.0.0 --port 8080

# Terminal TUI
python hashira.py tui

# Native desktop app
python hashira.py desktop

# CLI scan on an authorized target
python hashira.py scan --target example.com --modules web-security,network-security

# Verify audit logs
python hashira.py audit verify
```

See [ARCHITECTURE.md](ARCHITECTURE.md), [REQUIREMENTS.md](REQUIREMENTS.md), [COMPATIBILITY.md](COMPATIBILITY.md), and [SECURITY.md](SECURITY.md) for additional details.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines, coding standards, and module validation steps.

## License

Licensed under the Apache 2.0 License. See [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). Only use against systems you are explicitly authorized to test.
