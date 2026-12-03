# Windows probe (lab 13) and Windows monitoring agent (lab 29) — optional deployment

Lab 13 teaches how `cmd.exe` parses a command line (`&`, `&&`, `||`, `|`, `^`, `%VAR%`); lab 29 reaches the same
interpreter through the SOAP 1.2 service `/soap/WindowsAgent`.
The range never imitates Windows with a Linux shell. These labs need a real Windows
container, so they only work on a Windows host.

On a Linux host, the Academy marks them **Unavailable on this host**. Its objectives,
walkthrough, code comparison and the guide in `docs/windows-command-injection.md` all
still work.

## Requirements

* Windows Server 2022, or Windows 10/11 Pro with Docker Desktop switched to **Windows containers**.
* Hyper-V isolation available (`isolation: hyperv` in the compose file).
* The Linux part of the range already running. On Docker Desktop, Linux containers keep
  running after you switch the engine to Windows containers.

## Steps

1. Copy the values of `AGENT_API_KEY` and `LAB_CONTROL_TOKEN` from `app/.env`.
2. In PowerShell, from this folder:

   ```powershell
   $env:AGENT_API_KEY = "<value from app/.env>"
   $env:LAB_CONTROL_TOKEN = "<value from app/.env>"
   docker compose -f docker-compose.windows.yml up -d --build
   ```

3. Switch Docker Desktop back to Linux containers. In `app/.env`, set
   `AGENT_WIN_URL=http://host.docker.internal:8701` and `AGENT_SOAPWIN_URL=http://host.docker.internal:8702`, then run `./nexaops up` (or `./nexaops up <address>` if
   the range runs on a lab-network address; the Windows agents themselves stay on `127.0.0.1:8701` and
   `127.0.0.1:8702`, reached only by the range's containers).
   NexaOps diagnostics now offers the **Windows site probe**, `/soap/WindowsAgent` answers, and the Academy
   enables labs 13 and 29.

## Running the Windows labs' regression tests

`./nexaops test` on Linux names `services/agent/tests/test_lab_windows.py::test_ampersand_runs_whoami` and
`services/agent/tests/test_api_soap_windows.py::test_site_token_expands_in_service_name` as *not run on this
platform*. To run them on this Windows host:

```powershell
# On Windows Server 2022 with Docker in Windows-containers mode, from the app folder:
docker build -f services/agent/Dockerfile.windows -t nexaops-osci-lab/agent-windows:1.0 .
docker run --rm --isolation=hyperv nexaops-osci-lab/agent-windows:1.0 `
  python -m pytest -q -rs -p no:cacheprovider C:\nexaops\tests\test_lab_windows.py C:\nexaops\tests\test_api_soap_windows.py
```

Expected: `4 passed` (2 per lab). See `docs/installation.md` (Platform tests) for details.

## Isolation limits (read before use)

Windows containers do not support the Linux controls the rest of the range relies on.
There is no read-only root filesystem, no capability dropping, no seccomp and no internal
network with an isolated gateway. The compose file keeps what Windows does offer:

* Hyper-V isolation (a separate kernel per container);
* the non-administrator `ContainerUser` account;
* CPU and memory limits;
* a port published on `127.0.0.1` only;
* an API key on every request.

The container still has the outbound network access of the Windows NAT network. Run it
only in a disposable VM that holds no credentials or data.

> Status: the Windows agent code and these files have **not been run on a Windows host**
> in this build. The Linux host used for development cannot run Windows containers.
