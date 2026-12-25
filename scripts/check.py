import os, subprocess, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
cmd = [os.path.join(root, "scripts", "build.cmd"), "cargo", "test", "--manifest-path", r"src-tauri\Cargo.toml", "-j", "6"]
sys.exit(subprocess.call(cmd, cwd=root))
