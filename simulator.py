"""Safe Test Simulator for RDRS (Ransomware Detection & Response System).

STRICTLY DEFENSIVE - EDUCATIONAL AND BENCHMARKING USE ONLY.
Operates exclusively within a designated sandbox directory (data/sandbox/).
Never touches real user files, never spreads, never executes malware.
"""

import argparse
import os
import pathlib
import time


def clean_sandbox(sandbox: pathlib.Path) -> None:
    """Safely wipe existing throwaway test files in the sandbox."""
    if sandbox.exists():
        for f in sandbox.glob("*"):
            if f.is_file():
                try:
                    f.unlink()
                except Exception:
                    pass
    print(f"[*] Sandbox cleaned: {sandbox.resolve()}")


def run_benign_simulation(sandbox: pathlib.Path, count: int = 20) -> None:
    """Simulate normal, benign office user activity (low entropy, low pace)."""
    sandbox.mkdir(parents=True, exist_ok=True)
    clean_sandbox(sandbox)
    print(f"[*] Simulating benign user file creation ({count} files)...")

    for i in range(count):
        txt_file = sandbox / f"doc_{i}.txt"
        txt_file.write_text(
            f"Quarterly Report {i}\nThis is a standard low-entropy business document.\n"
            f"Department: Cybersecurity defensive audit.\nDate: 2026-11-27.\n" * 10,
            encoding="utf-8",
        )
        print(f"  [+] Created benign document: {txt_file.name}")
        time.sleep(0.15)  # Normal user editing pace

    print("[*] Benign simulation complete. Detector threat level should remain NORMAL.\n")


def run_attack_simulation(sandbox: pathlib.Path, count: int = 50) -> None:
    """Simulate ransomware attack pattern as specified in Section 15 of Build Guide:
    1. Create N throwaway normal text files.
    2. Rapidly overwrite with high-entropy pseudo-random bytes.
    3. Mass-rename files with .locked extension.
    """
    sandbox.mkdir(parents=True, exist_ok=True)
    clean_sandbox(sandbox)
    time.sleep(0.5)

    print(f"[*] Phase 1: Generating {count} throwaway baseline files in sandbox...")
    files = []
    for i in range(count):
        f = sandbox / f"user_document_{i}.txt"
        f.write_text("Confidential financial statement and business record.\n" * 5)
        files.append(f)
        time.sleep(0.01)
    print(f"[*] Phase 1 complete: {len(files)} baseline files generated.")

    print("\n[*] Pausing 2 seconds for monitor calibration...")
    time.sleep(2)

    print(f"\n[*] Phase 2: Launching simulated ransomware attack burst...")
    print("    -> Overwriting files with high-entropy bytes (os.urandom)")
    print("    -> Rapidly renaming files with .locked extension")

    start_time = time.time()
    for f in files:
        if f.exists():
            # 1. High entropy payload simulation (20 KB random bytes)
            f.write_bytes(os.urandom(20000))
            # 2. Extension mutation (retry briefly if Windows watcher holds a read handle)
            locked_f = f.with_suffix(".locked")
            for attempt in range(5):
                try:
                    f.rename(locked_f)
                    break
                except PermissionError:
                    time.sleep(0.05)
            time.sleep(0.02)  # High speed encryption burst

    elapsed = time.time() - start_time
    rate = count / max(0.001, elapsed) * 60
    print(f"\n[+] Simulated attack complete in {elapsed:.2f} seconds ({rate:.0f} files/min)!")
    print("[+] Check RDRS console & dashboard: Threat level should escalate to CRITICAL.")
    print("[+] Evidence should be automatically preserved in data/quarantine/.")
    print("[+] Multi-format forensic reports should be generated in reports/.\n")


def main():
    parser = argparse.ArgumentParser(description="RDRS Safe Testing Sandbox Simulator")
    parser.add_argument("--attack", action="store_true", help="Run simulated ransomware burst attack (Section 15)")
    parser.add_argument("--benign", action="store_true", help="Simulate normal, non-malicious user activity")
    parser.add_argument("--clean", action="store_true", help="Clean throwaway sandbox files")
    parser.add_argument("--count", type=int, default=50, help="Number of files to generate (default: 50)")
    parser.add_argument("--sandbox", default="data/sandbox", help="Sandbox folder path (default: data/sandbox)")
    args = parser.parse_args()

    sandbox_path = pathlib.Path(args.sandbox)

    if args.clean:
        clean_sandbox(sandbox_path)
    elif args.benign:
        run_benign_simulation(sandbox_path, count=args.count)
    else:
        # Default or explicit --attack
        run_attack_simulation(sandbox_path, count=args.count)


if __name__ == "__main__":
    main()
