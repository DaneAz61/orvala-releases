"""Run the shipping beta Mac client from an independently identified local candidate."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import plistlib
import re
import shutil

import cloud_release as packages
import verify_published_macos as client


MENU_FRAMES = ("inicio", "mundo", "personagens", "viajantes-masculinos", "miniatura", "biblioteca", "duelo")


def native_check(app, work, evidence, name, arguments, marker=None):
    state = client.run_client(app, work, evidence, name, arguments, marker)
    lines = (evidence / f"{name}.log").read_text(encoding="utf-8", errors="replace").splitlines()
    errors = list(dict.fromkeys(line.strip() for line in lines if packages.BOOT_FAILURE_PATTERN.search("\n" + line)))
    state["error_count"] = len(errors)
    state["errors"] = [re.sub(r"(?:https?|res|user)://\S+|/Users/\S+", "[path]", line)[:320] for line in errors[:12]]
    state["renderer"] = next((line.strip()[:300] for line in lines if line.strip().startswith("OpenGL API ")), None)
    print("MAC_NATIVE_CHECK", name, json.dumps(state, ensure_ascii=True), flush=True)
    return state


def run(args):
    require = packages.require
    require(platform.system() == "Darwin" and platform.machine() == "arm64", "Apple Silicon is required.")
    require(re.fullmatch(r"[0-9a-f]{40}", args.commit), "Expected a full source commit.")
    expected_hash = client.valid_sha256(args.manifest_sha256)
    expected_pck = client.valid_sha256(args.pck_sha256)
    downloads = args.downloads.resolve()
    work = args.work.resolve()
    require(not work.exists() and work.parent.is_dir(), "Use a new private work directory.")
    work.mkdir()
    extracted = work / "extracted"
    extracted.mkdir()
    evidence = work / "evidence"
    evidence.mkdir()
    manifest_path = downloads / "macos-arm64.json"
    require(packages.sha256_file(manifest_path) == expected_hash, "Manifest SHA-256 differs.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    version = args.version
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "Unexpected version.")
    require(manifest["version"] == version and manifest["platform"] == "macos-arm64"
            and manifest["status"] == "beta" and manifest["notarized"] is False,
            "Manifest belongs to a different channel or version.")

    bootstrap = downloads / "Instalar-Orvala-Mac.zip"
    packages.verify_file(bootstrap, packages.BOOTSTRAP_SIZE, packages.BOOTSTRAP_SHA256)
    boot_dir = work / "bootstrap"
    boot_dir.mkdir()
    installer = packages.extract_bootstrap(bootstrap, boot_dir)
    report = {"commit": args.commit, "version": version, "architecture": platform.machine(),
              "macOS": platform.mac_ver()[0], "manifest_sha256": expected_hash, "notarized_game": False}
    packages.trust(installer, prefix="installer", evidence=report)
    validator = installer / "Contents/Resources/validate.js"
    stage = work / "parts"
    stage.mkdir()
    shutil.copyfile(manifest_path, stage / "manifest.json")
    packages.jxa(validator, "manifest", stage / "manifest.json", "")
    digest = hashlib.sha256()
    parts = []
    for index, item in enumerate(manifest["parts"], 1):
        name = f"Orvala-Mac-arm64-{version}.zip.part{index:02d}"
        expected_url = f"https://github.com/DaneAz61/orvala-releases/releases/download/v{version}/{name}"
        require(item["url"] == expected_url, "Unexpected part name or origin.")
        path = downloads / name
        local = stage / f"part-{index}"
        require(path.is_file() and not path.is_symlink() and path.stat().st_size == item["size"], "Invalid part.")
        part_digest = hashlib.sha256()
        with path.open("rb") as reader:
            for data in iter(lambda: reader.read(4 * 1024 * 1024), b""):
                digest.update(data)
                part_digest.update(data)
        require(part_digest.hexdigest() == item["sha256"], f"Part {index} SHA-256 differs.")
        path.rename(local)
        parts.append(local)
    require(digest.hexdigest() == manifest["sha256"] and sum(p.stat().st_size for p in parts) == manifest["size"],
            "The complete ZIP differs from its approved manifest.")
    listing = packages.jxa(validator, "parts", stage)
    expanded, files, space = map(int, listing.splitlines()[0].split("\t"))
    require(shutil.disk_usage(work).free > space, "Insufficient extraction space.")
    table = stage / "archive.tsv"
    table.write_text(listing + "\n", encoding="utf-8")
    packages.stream_extract(parts, extracted)
    packages.jxa(validator, "permissions", table, extracted)
    packages.jxa(validator, "extracted", table, extracted)
    app = extracted / "Orvala.app"
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    require(info.get("CFBundleShortVersionString") == version and info.get("CFBundleVersion") == version
            and info.get("CFBundleIdentifier") == "br.com.playable.orvala" and info.get("LSMinimumSystemVersion") == "13.0",
            "The actual app metadata differs.")
    require(packages.sha256_file(app / "Contents/Resources/Orvala.pck") == expected_pck,
            "The app PCK differs from the tested Windows export.")
    packages.command(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(app)], "Verify beta code signatures")
    raw = packages.command(["/usr/bin/codesign", "-d", "--entitlements", ":-", str(app)], "Verify game entitlements")
    rights = plistlib.loads(raw.stdout)
    require(all(rights.get(k) is True for k in packages.JIT_ENTITLEMENTS), "Missing .NET JIT entitlements.")
    report.update(pck_sha256=expected_pck, zip_sha256=digest.hexdigest(), parts=len(parts), files=files,
                  expanded_bytes=expanded, verified_signatures=True)
    report["library"] = native_check(app, work, evidence, "library",
        ["--headless", "--max-fps", "60", "--quit-after", "600", "--", "--library-entry-smoke"], packages.BOOT_MARKER)
    require(report["library"]["passed"], "Native .NET library smoke failed.")
    images = work / "menu-images"
    images.mkdir()
    window = ["--verbose", "--resolution", "1280x800", "--max-fps", "60"]
    report["menus"] = native_check(app, work, evidence, "menus", [*window, "--quit-after", "600", "--",
        "--orvala-menu-smoke", f"--orvala-menu-shots={images}"], client.MENU_MARKER)
    report["startup"] = native_check(app, work, evidence, "startup", [*window, "--quit-after", "100"])
    report["images"] = {}
    report["image_sha256"] = {}
    for route in MENU_FRAMES:
        frame = images / f"{route}.png"
        if frame.is_file():
            report["images"][route] = client.png_dimensions(frame)
            report["image_sha256"][route] = packages.sha256_file(frame)
    print("MAC_NATIVE_FRAMES", json.dumps({"dimensions": report["images"], "sha256": report["image_sha256"]}), flush=True)
    require(report["menus"]["passed"] and report["menus"]["renderer"], "The menu flow failed with the default Mac audio/graphics drivers.")
    require(report["startup"]["passed"] and report["startup"]["renderer"], "Normal window startup failed with the default Mac drivers.")
    require(set(report["images"]) == set(MENU_FRAMES) and len(set(report["image_sha256"].values())) == len(MENU_FRAMES),
            "The seven expected, distinct menu frames were not all rendered.")
    require(all(w >= 640 and h >= 400 for w, h in report["images"].values()), "Unexpected menu resolution.")
    packages.write_json(evidence / "result.json", report)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("version", "commit", "manifest-sha256", "pck-sha256"):
        parser.add_argument("--" + key, required=True)
    for key in ("downloads", "work"):
        parser.add_argument("--" + key, required=True, type=Path)
    run(parser.parse_args())
