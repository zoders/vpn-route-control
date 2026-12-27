"""Bounded checks using disposable loopback SOCKS inbounds, never the gateway service."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

if __package__:
    from . import xray_client, xray_fetch
else:
    import xray_client, xray_fetch

STATE = {"running": False}
STOP = threading.Event()
MUTEX = threading.Lock()


def status():
    return STATE.copy()


def cancel():
    STOP.set()


def core(test=False):
    binary = shutil.which("vrc-xray") or shutil.which("xray")
    if not binary:
        raise ValueError("Для проверки туннеля нужен Xray-core")
    command = [binary, "run", "-format", "json", "-config", "stdin:"]
    if test:
        command.append("-test")
    if os.geteuid() == 0:
        command = ["setpriv", "--reuid=nobody", "--regid=nogroup", "--clear-groups", "--no-new-privs", *command]
    return command


def environment():
    return {"XRAY_LOCATION_ASSET": "/usr/local/share/vpn-route-control/xray", "GOMEMLIMIT": "64MiB",
            "PATH": "/usr/local/bin:/usr/bin:/bin"}


def validate(config):
    try:
        subprocess.run(core(True), input=json.dumps(config).encode(), stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=10, env=environment(), check=True)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Xray-core отклонил профиль. Маршрут сохранён") from None


def isolated(config, port):
    cfg = xray_client.gateway(config)
    socks = cfg["inbounds"][-1]
    socks["port"] = port
    cfg["inbounds"] = [socks]
    # A direct exception for the test URL must not produce a false VPN success.
    for out in cfg["outbounds"]:
        if out["protocol"] == "freedom":
            out.update(protocol="blackhole", settings={})
    return cfg


def tunnel(config):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cfg = isolated(config, port)
    proc = subprocess.Popen(core(), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=environment())
    try:
        proc.stdin.write(json.dumps(cfg).encode())
        proc.stdin.close()
        for _ in range(80):
            if STOP.wait(.05) or proc.poll() is not None:
                raise OSError()
            try:
                with socket.create_connection(("127.0.0.1", port), .2):
                    break
            except OSError:
                continue
        else:
            raise TimeoutError()
        start = time.monotonic()
        res = subprocess.run(["curl", "-q", "--silent", "--max-time", "8", "--noproxy", "",
            "--proxy", f"socks5h://127.0.0.1:{port}", "-o", "/dev/null", "-w", "%{http_code}",
            "https://www.gstatic.com/generate_204"], capture_output=True, timeout=10, check=True)
        if res.stdout != b"204" or proc.poll() is not None:
            raise OSError()
        return round((time.monotonic()-start)*1000)
    finally:
        proc.kill()
        proc.wait()
        if not proc.stdin.closed:
            proc.stdin.close()


def measure(row, mode):
    if STOP.is_set():
        return
    try:
        if row.get("demo"):
            ms = 20 + int(row["id"][:2], 16) + (80 if mode == "tunnel" else 0)
        elif mode == "tcp":
            result = subprocess.run([sys.executable, __file__], input=json.dumps([row["endpoint"], row.get("doh", False)]).encode(),
                                    timeout=6, check=True, capture_output=True)
            ms = int(result.stdout)
        else:
            ms = tunnel(row["config"])
    except (subprocess.SubprocessError, ValueError, OSError):
        ms = None
    return {"ms": ms, "at": int(time.time())}


def start(rows, mode, save):
    if mode == "tunnel" and any(not r.get("demo") for r in rows):
        core()
    if not MUTEX.acquire(False):
        raise ValueError("Проверка уже выполняется")
    STOP.clear()
    STATE.update(running=True, done=0, total=len(rows), mode=mode)

    def run():
        results = {}
        try:
            with ThreadPoolExecutor(max_workers=3 if mode == "tcp" else 1) as pool:
                jobs = {pool.submit(measure, r, mode): (r["id"], r["signature"]) for r in rows}
                for job in as_completed(jobs):
                    if STOP.is_set():
                        break
                    results[jobs[job]] = job.result()
                    STATE["done"] += 1
                    if len(results) >= (5 if mode == "tcp" else 1):
                        save(results)
                        results.clear()
                if results:
                    save(results)
        finally:
            STATE.update(running=False, cancelled=STOP.is_set())
            MUTEX.release()
    threading.Thread(target=run, daemon=True).start()


if __name__ == "__main__":
    endpoint, doh = json.load(sys.stdin)
    host, port = endpoint.rsplit(":", 1)
    address = xray_fetch.public_addresses(host, int(port), doh)[0]
    start_time = time.monotonic()
    with socket.create_connection((address, int(port)), timeout=4):
        print(round((time.monotonic()-start_time)*1000))
