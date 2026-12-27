"""Check the base interpreter in isolated mode before launching this project."""
from pathlib import Path
import sys
import sysconfig


def main():
    target = Path(__file__).resolve().parent / ".venv" / "stdlib-fix" / "secrets.py"
    try:
        import secrets
    except NameError as error:
        # One local Python 3.14 installation has an edited standard library.
        # Correct the missing import only in a private copy for this app.
        if error.name != "SystemRandom" or sys.version_info[:2] != (3, 14):
            raise
        source = Path(sysconfig.get_path("stdlib")) / "secrets.py"
        module = source.read_text(encoding="utf-8")
        broken = "\nimport random\n\n_sysrand = SystemRandom()"
        if module.count(broken) != 1:
            raise
        fixed = module.replace(broken, "\nfrom random import SystemRandom\n\n_sysrand = SystemRandom()")
        if not target.exists() or target.read_text(encoding="utf-8") != fixed:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(fixed, encoding="utf-8")
            print("Restored the missing SystemRandom import in the project environment.")
    else:
        # Stop using our copy if the base installation has been repaired.
        if target.is_file() and target.read_text(encoding="utf-8") == Path(secrets.__file__).read_text(encoding="utf-8"):
            target.unlink()


if __name__ == "__main__":
    main()
