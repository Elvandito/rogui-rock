#!/usr/bin/env bash
# Reproducible Linux build/repack script for ROGUI 4.0 ROCK PORT.
# Preserves ext4 filesystem format, Linux security.selinux xattrs, and vbmeta flags=0x3.
# Never invokes adb, fastboot, or device tools.
#
# Requirements on Linux host:
#   python3 (with brotli), git, brotli, zip, unzip, e2fsprogs (e2fsck/resize2fs),
#   img2sdat (or android-tools-fsutils img2simg + img2sdat), and root/sudo for loop-mounting ext4
#   (preserving exact security.selinux xattrs on every inode).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INPUT_ZIP="${1:-$ROOT/input/ROGUI4.0_ROCKPORT_Android14.zip}"
EXPECTED_SHA="f9e94109afd9f880cbb3f46147a5be2d0392e9911787395755430404edb186d3"
WORK_DIR="$ROOT/extracted/linux_build"
OUT_ZIP="$ROOT/output/ROGUI4.0_ROCKPORT_Android14_patched.zip"

if [[ ! -f "$INPUT_ZIP" ]]; then
  echo "ERROR: Input ROM ZIP not found: $INPUT_ZIP" >&2
  exit 1
fi

echo "[1/6] Verifying original input SHA-256 (read-only)..."
ACTUAL_SHA="$(sha256sum "$INPUT_ZIP" | awk '{print $1}')"
if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  echo "ERROR: SHA-256 mismatch! expected=$EXPECTED_SHA actual=$ACTUAL_SHA" >&2
  exit 1
fi

echo "[2/6] Extracting base images and streaming *.new.dat.br -> ext4 *.img..."
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/zip_stage" "$WORK_DIR/mnt"
python3 "$ROOT/tools/inventory/extract_metadata_and_images.py"
python3 "$ROOT/tools/inventory/sdat_br_to_img.py" system system_ext product vendor

cp -a "$ROOT/extracted/images/META-INF" "$WORK_DIR/zip_stage/"
cp -a "$ROOT/extracted/images/boot.img" "$WORK_DIR/zip_stage/"
cp -a "$ROOT/extracted/images/vendor_boot.img" "$WORK_DIR/zip_stage/"
cp -a "$ROOT/extracted/images/vbmeta.img" "$WORK_DIR/zip_stage/"
cp -a "$ROOT/extracted/images/vbmeta_system.img" "$WORK_DIR/zip_stage/"
cp -a "$ROOT/extracted/images/vbmeta_vendor.img" "$WORK_DIR/zip_stage/"
cp -a "$ROOT/extracted/images/dynamic_partitions_op_list" "$WORK_DIR/zip_stage/"

echo "[3/6] Applying hardened updater-script & metadata patch..."
git -C "$WORK_DIR/zip_stage" apply "$ROOT/patches/packages/updater-script-and-metadata.patch"

apply_ext4_patches() {
  local part="$1"
  shift
  local img="$ROOT/extracted/images/${part}.img"
  local mnt="$WORK_DIR/mnt/${part}"
  mkdir -p "$mnt"
  echo "[4/6] Loop-mounting ${part}.img (preserving security.selinux xattrs)..."
  sudo mount -o loop,rw "$img" "$mnt"
  trap 'sudo umount "$mnt" 2>/dev/null || true' RETURN
  "$@" "$mnt"
  sync
  sudo umount "$mnt"
  trap - RETURN
  e2fsck -fy "$img" || true
}

patch_vendor() {
  local mnt="$1"
  cat "$ROOT/patches/sepolicy/poco_m5_restored_vendor_types.cil" | sudo tee -a "$mnt/etc/selinux/vendor_sepolicy.cil" >/dev/null
  sudo git -C "$mnt" apply -p2 "$ROOT/patches/sepolicy/vendor_file_contexts.patch"
  sudo git -C "$mnt" apply -p2 "$ROOT/patches/init/init.rock.nfc.rc.patch"
  sudo git -C "$mnt" apply -p2 "$ROOT/patches/init/init_mt6789_stop_respawn_loops.patch"
  sudo git -C "$mnt" apply -p2 "$ROOT/patches/vendor/vendor_sku_and_codename_fixes.patch"
}

patch_product() {
  local mnt="$1"
  sudo git -C "$mnt" apply -p2 "$ROOT/patches/overlays/product_camera_and_overlay_plan.patch"
  sudo git -C "$mnt" apply -p2 "$ROOT/patches/overlays/product_sf_tuning_cleanup.patch"
}

patch_system() {
  local mnt="$1"
  sudo git -C "$mnt" apply -p1 "$ROOT/patches/framework/system_fod_and_buildprop.patch"
}

apply_ext4_patches vendor patch_vendor
apply_ext4_patches product patch_product
apply_ext4_patches system patch_system

echo "[5/6] Repacking ext4 partitions -> sparse -> new.dat.br (requires img2simg + img2sdat + brotli)..."
for part in system system_ext product vendor; do
  img2simg "$ROOT/extracted/images/${part}.img" "$WORK_DIR/${part}.sparse.img"
  img2sdat "$WORK_DIR/${part}.sparse.img" -o "$WORK_DIR/zip_stage" -v 4 -p "$part"
  brotli -q 6 -f "$WORK_DIR/zip_stage/${part}.new.dat" -o "$WORK_DIR/zip_stage/${part}.new.dat.br"
  rm -f "$WORK_DIR/zip_stage/${part}.new.dat" "$WORK_DIR/${part}.sparse.img"
done

echo "[6/6] Assembling output ZIP & running offline validation suite..."
(cd "$WORK_DIR/zip_stage" && zip -r -0 "$OUT_ZIP" .)
sha256sum "$OUT_ZIP" > "$ROOT/output/ROGUI4.0_ROCKPORT_Android14_patched.zip.sha256"
python3 "$ROOT/tools/validate/run_offline_suite.py"
echo "Done! Output: $OUT_ZIP (Not physically tested; no connected device was used.)"
