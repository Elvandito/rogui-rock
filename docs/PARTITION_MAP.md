# Partition Map — ROGUI 4.0 ROCK PORT

Source evidence:
- `extracted/images/dynamic_partitions_op_list`
- `extracted/images/META-INF/com/google/android/updater-script`
- `reports/input-inventory.json`
- `reports/phase0-image-headers.json`

## 1. Dynamic Partitions (`main` Group)

`dynamic_partitions_op_list` defines a single dynamic partition group `main` with maximum size **`10,173,579,264` bytes** (~9.47 GiB):

| Partition | Group | Resized Size (bytes) | Compressed Archive Entry | Compressed Size (bytes) | Transfer List |
|---|---|---|---|---|---|
| `system` | `main` | 4,103,729,152 | `system.new.dat.br` | 2,721,181,935 | `system.transfer.list` (38,621 B) |
| `system_ext` | `main` | 1,299,677,184 | `system_ext.new.dat.br` | 697,395,123 | `system_ext.transfer.list` (11,980 B) |
| `product` | `main` | 2,071,371,776 | `product.new.dat.br` | 910,501,683 | `product.transfer.list` (19,324 B) |
| `vendor` | `main` | 1,091,858,432 | `vendor.new.dat.br` | 371,833,915 | `vendor.transfer.list` (9,856 B) |
| **Total** | `main` | **8,566,636,544** | — | **4,700,912,656** | — |

Note: `odm` is **not** present in `ROGUI4.0_ROCKPORT_Android14.zip`.

## 2. Raw Flashed Partitions (`updater-script`)

`META-INF/com/google/android/updater-script` flashes each raw image to **both** A/B slots (`/dev/block/by-name/*_a` and `*_b`):

| Image | Size (bytes) | Format / Header | Target Block Nodes |
|---|---|---|---|
| `boot.img` | 67,108,864 | `ANDROID!` v4 (`os_version=12.0.0`, `os_patch_level=2023-11`) | `boot_a`, `boot_b` |
| `vendor_boot.img` | 67,108,864 | `VNDRBOOT` v4 (`page_size=4096`, `dtb_size=197217`) | `vendor_boot_a`, `vendor_boot_b` |
| `vbmeta.img` | 8,388,608 | `AVB0` (`avbtool 1.2.0`, `flags=0x3`) | `vbmeta_a`, `vbmeta_b` |
| `vbmeta_system.img` | 8,388,608 | `AVB0` (`avbtool 1.2.0`, `flags=0x0`) | `vbmeta_system_a`, `vbmeta_system_b` |
| `vbmeta_vendor.img` | 8,388,608 | `AVB0` (`avbtool 1.2.0`, `flags=0x0`) | `vbmeta_vendor_a`, `vbmeta_vendor_b` |
