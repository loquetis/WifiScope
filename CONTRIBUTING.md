# Contributing to WifiScope

Thanks for helping improve WifiScope, a Windows Wi-Fi analyzer (nearby networks, channel congestion, signal graph, packet capture, and an in-app packet viewer).

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Report bugs and suggest features

Use [GitHub Issues](https://github.com/loquetis/WifiScope/issues):

- **Bugs:** open a [bug report](https://github.com/loquetis/WifiScope/issues/new?template=bug_report.yml). Include the WifiScope version, Windows version, steps to reproduce, expected vs actual behavior, and logs or screenshots if you have them. The app log is `%APPDATA%\WifiScope\wifiscope.log` (or under `WIFISCOPE_DATA` if you set that).
- **Features:** open a [feature request](https://github.com/loquetis/WifiScope/issues/new?template=feature_request.yml). Describe the problem and the change you want.

Do **not** open a public issue for a security problem. Follow [SECURITY.md](SECURITY.md) instead.

## Development workflow

1. Fork [loquetis/WifiScope](https://github.com/loquetis/WifiScope) and clone your fork.
2. Create a branch from `main` for your change.
3. Make the change and run the tests below.
4. Push the branch to your fork and open a pull request against `main`. Fill in the pull request template.

Keep pull requests focused. Match the existing code: Python standard library only for the app, a localhost-only server, and a web UI that builds the DOM as text (charts on canvas).

## Run from source

The app is Python 3 and uses only the standard library at runtime. On Windows:

```text
python launcher.py
python launcher.py --no-window --port 8775
```

`--no-window` starts the localhost server without opening the Edge app window. The default port is `8775` (`WIFISCOPE_PORT`). Data lives in `%APPDATA%\WifiScope` unless `WIFISCOPE_DATA` is set.

Wi-Fi scanning uses `netsh` and works on Windows. Packet capture needs Windows Packet Monitor (`pktmon`) and administrator rights.

## Build

On Windows, from the repo root:

```text
powershell -File build.ps1
```

`build.ps1` creates or reuses a venv, installs PyInstaller, and builds a one-file windowed `dist\WifiScope.exe`. Edit the venv path at the top of `build.ps1` if needed. You can also install PyInstaller and run:

```text
pyinstaller --noconfirm --clean --distpath dist --workpath build WifiScope.spec
```

`requirements.txt` lists PyInstaller (build) and Playwright (UI tests only).

## Tests

From the repo root:

```text
python tests/test_engine.py
python tests/test_server.py
python tests/test_should_exit.py
python tests/test_single_instance.py
python tests/test_capture.py
python tests/test_capture_api.py
python tests/test_viewer.py
python tests/test_viewer_api.py
python tests/uitest.py
python tests/test_windows.py
python tests/test_capture_windows.py
```

- `test_engine.py`, `test_server.py`, `test_should_exit.py`, `test_single_instance.py`, `test_capture.py`, `test_capture_api.py`, `test_viewer.py`, and `test_viewer_api.py` use fakes or synthetic captures and can run off Windows.
- `uitest.py` needs Playwright (`pip install playwright`) and a Chromium/Chrome browser.
- `test_windows.py` is Windows-only and read-only (real `netsh` output).
- `test_capture_windows.py` is Windows-only. Run it as administrator for the real `pktmon` capture; without admin it only checks the refusal path.

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md).
