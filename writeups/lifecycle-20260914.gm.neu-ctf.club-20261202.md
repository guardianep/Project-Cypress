# CTF lifecycle report — https://20260914.gm.neu-ctf.club/

- Scope: https://20260914.gm.neu-ctf.club/ (NEU CTF Back to School (authorized team training target))
- Started: 2026-12-02T23:26:47+0000
- Pages visited: 10
- Files collected: 8

## Collected files

| file | magic | ext | size |
|---|---|---|---|
| file.txt | unknown | .txt | 26B |
| Recipe.txt | unknown | .txt | 377B |
| locker_image.jpg | jpeg | .jpg | 6740B |
| School_CTF.jpg | jpeg | .jpg | 69507B |
| Homework1.jpg | unknown | .jpg | 31B |
| static.png | png | .png | 683225B |
| schedule.png | png | .png | 18450B |
| xorientation | unknown | .none | 91852B |

## Techniques applied

- **strings-flag** on `file.txt` — 1 candidate(s) extracted
  - candidate: `CTF{y0u_0p3n3d_th3_f113}`
- **xor-header** on `xorientation` — decoded with XOR key 2 into jpeg file: artifacts/xor-header-xorientation/xor-key2-jpeg.bin
- **appended-data** on `schedule.png` — carved 95 trailing bytes
  - candidate: `CTF{welcome_back_to_the_stack}`
- **encoding-layers** on `Recipe.txt` — split 4 labeled layers; layer 1: decoded base64; layer 2: decoded hex; layer 3: decoded hex; layer 4: decoded hex
- **metadata-fields** on `locker_image.jpg` — 1 metadata field(s) extracted to metadata.json
  - candidate: `CTF{1_d0nt_kn0w}`

## Verified flags

- `CTF{y0u_0p3n3d_th3_f113}` verified against https://20260914.gm.neu-ctf.club/0e96cc63cbcabf1e3e6a22c0c7b806e8fe81365dc427fb9dd7b77ac33cff80a3

## Evidence ledger

```
{"ts": "2026-12-02T23:26:47+0000", "stage": "scope", "url": "https://20260914.gm.neu-ctf.club/", "note": "NEU CTF Back to School (authorized team training target)"}
```
```
{"ts": "2026-12-02T23:28:12+0000", "stage": "recon", "pages": ["https://20260914.gm.neu-ctf.club/", "https://20260914.gm.neu-ctf.club/0e96cc63cbcabf1e3e6a22c0c7b806e8fe81365dc427fb9dd7b77ac33cff80a3", "https://20260914.gm.neu-ctf.club/c5c1f9be44159321b17f234c5178ce3087db10395ca93874a15e7f26e0142496", "https://20260914.gm.neu-ctf.club/d331307a0085a4ceac9a105a8ef3587efe090b4521eb4d153030772f3304df77", "https://20260914.gm.neu-ctf.club/732fe5cd37c7735561a8cedb2ef1726d529edcdc7e2483f908d68d4f7a409fa9", "https://20260914.gm.neu-ctf.club/6054e15eb20d49ece65a2f35b5301e764060ea441767d7e3d35821dc234d5b72", "https://20260914.gm.neu-ctf.club/4b9ded7b3b4e0cd33f913284d276414a59f80898227ed11299c85728f08e3be7", "https://20260914.gm.neu-ctf.club/900f0ce9134111ea30bf3919e798a306bbc904f9e79d69fc9f7d82a501085ea6", "https://20260914.gm.neu-ctf.club/97472b7844ed6009a6aba1d98966c71441671fe85e97dd6a96589aa97aadc16b", "https://20260914.gm.neu-ctf.club/adce9daf0ac4ba1a1efad7416319f3243025bb2cd7a071b5c08f736cad51120b"]}
```
```
{"ts": "2026-12-02T23:28:14+0000", "stage": "collect", "files": {"file.txt": "11ccb47049f13222253a6c8a2815b6940724afdc25f91942a704d528d4a49c3f", "Recipe.txt": "7589771d39aabc2008b05d3feed42dd341421d54383247d8ce917e5a58423f78", "locker_image.jpg": "d69d1e428dbf275f1da74ee70573a7ea87ca2a5c64327235b99333070494d510", "School_CTF.jpg": "352bb827edcbc66737a8dad0979990f6dabee03203592c62047a66fda97a3501", "Homework1.jpg": "c534fbee389ca009e3726a1b2608a1571ec61a60f051f8cd96119a5124dc7918", "static.png": "a732362ebbeddd814facbfeda01181537df211a6703c92517f903633ae5c8a80", "schedule.png": "d6fca84c3a2c7a511ba3fa2b79fc39359034af11d295134ff9a116aa36ffe8b1"}}
```
```
{"ts": "2026-12-02T23:28:14+0000", "stage": "triage", "files": {"file.txt": "unknown", "Recipe.txt": "unknown", "locker_image.jpg": "jpeg", "School_CTF.jpg": "jpeg", "Homework1.jpg": "unknown", "static.png": "png", "schedule.png": "png"}}
```
```
{"ts": "2026-12-02T23:28:14+0000", "stage": "analyze", "proposals": [{"file": "file.txt", "technique": "strings-flag", "reason": "1 flag-shaped string(s) in raw bytes"}, {"file": "Recipe.txt", "technique": "encoding-layers", "reason": "labeled encoding layers (Layer N) present"}, {"file": "locker_image.jpg", "technique": "strings-flag", "reason": "1 flag-shaped string(s) in raw bytes"}, {"file": "locker_image.jpg", "technique": "metadata-fields", "reason": "XMP metadata block present"}, {"file": "locker_image.jpg", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "School_CTF.jpg", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "Homework1.jpg", "technique": "strings-flag", "reason": "1 flag-shaped string(s) in raw bytes"}, {"file": "Homework1.jpg", "technique": "wrong-extension", "reason": "file is plain text but has .jpg extension"}, {"file": "static.png", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "schedule.png", "technique": "appended-data", "reason": "95 bytes appended after PNG IEND"}, {"file": "schedule.png", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}]}
```
```
{"ts": "2026-12-02T23:28:20+0000", "stage": "collect", "files": {"file.txt": "11ccb47049f13222253a6c8a2815b6940724afdc25f91942a704d528d4a49c3f", "Recipe.txt": "7589771d39aabc2008b05d3feed42dd341421d54383247d8ce917e5a58423f78", "locker_image.jpg": "d69d1e428dbf275f1da74ee70573a7ea87ca2a5c64327235b99333070494d510", "School_CTF.jpg": "352bb827edcbc66737a8dad0979990f6dabee03203592c62047a66fda97a3501", "Homework1.jpg": "c534fbee389ca009e3726a1b2608a1571ec61a60f051f8cd96119a5124dc7918", "static.png": "a732362ebbeddd814facbfeda01181537df211a6703c92517f903633ae5c8a80", "schedule.png": "d6fca84c3a2c7a511ba3fa2b79fc39359034af11d295134ff9a116aa36ffe8b1", "xorientation": "ee62f203570d80219f5597918b3d7002f27ad1f398267da8e844c8cdfcd8861b"}}
```
```
{"ts": "2026-12-02T23:28:22+0000", "stage": "analyze", "proposals": [{"file": "file.txt", "technique": "strings-flag", "reason": "1 flag-shaped string(s) in raw bytes"}, {"file": "Recipe.txt", "technique": "encoding-layers", "reason": "labeled encoding layers (Layer N) present"}, {"file": "locker_image.jpg", "technique": "strings-flag", "reason": "1 flag-shaped string(s) in raw bytes"}, {"file": "locker_image.jpg", "technique": "metadata-fields", "reason": "XMP metadata block present"}, {"file": "locker_image.jpg", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "School_CTF.jpg", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "Homework1.jpg", "technique": "strings-flag", "reason": "1 flag-shaped string(s) in raw bytes"}, {"file": "Homework1.jpg", "technique": "wrong-extension", "reason": "file is plain text but has .jpg extension"}, {"file": "static.png", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "schedule.png", "technique": "appended-data", "reason": "95 bytes appended after PNG IEND"}, {"file": "schedule.png", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "xorientation", "technique": "xor-header", "reason": "first bytes match jpeg under XOR key 2"}]}
```
```
{"ts": "2026-12-02T23:28:22+0000", "stage": "exploit", "file": "file.txt", "technique": "strings-flag", "candidates": ["CTF{y0u_0p3n3d_th3_f113}"], "notes": ["1 candidate(s) extracted"], "artifacts": "/home/user/workspace/tgc/challenges/lifecycle/artifacts/strings-flag-file"}
```
```
{"ts": "2026-12-02T23:28:23+0000", "stage": "verify", "flag": "CTF{y0u_0p3n3d_th3_f113}", "page": "https://20260914.gm.neu-ctf.club/0e96cc63cbcabf1e3e6a22c0c7b806e8fe81365dc427fb9dd7b77ac33cff80a3", "verified": true}
```
```
{"ts": "2026-12-02T23:28:24+0000", "stage": "analyze", "proposals": [{"file": "file.txt", "technique": "strings-flag", "reason": "1 flag-shaped string(s) in raw bytes"}, {"file": "Recipe.txt", "technique": "encoding-layers", "reason": "labeled encoding layers (Layer N) present"}, {"file": "locker_image.jpg", "technique": "strings-flag", "reason": "1 flag-shaped string(s) in raw bytes"}, {"file": "locker_image.jpg", "technique": "metadata-fields", "reason": "XMP metadata block present"}, {"file": "locker_image.jpg", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "School_CTF.jpg", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "Homework1.jpg", "technique": "strings-flag", "reason": "1 flag-shaped string(s) in raw bytes"}, {"file": "Homework1.jpg", "technique": "wrong-extension", "reason": "file is plain text but has .jpg extension"}, {"file": "static.png", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "schedule.png", "technique": "appended-data", "reason": "95 bytes appended after PNG IEND"}, {"file": "schedule.png", "technique": "pixel-threshold", "reason": "raster image: pixel thresholding may reveal hidden content"}, {"file": "xorientation", "technique": "xor-header", "reason": "first bytes match jpeg under XOR key 2"}]}
```
```
{"ts": "2026-12-02T23:28:24+0000", "stage": "exploit", "file": "xorientation", "technique": "xor-header", "candidates": [], "notes": ["decoded with XOR key 2 into jpeg file: artifacts/xor-header-xorientation/xor-key2-jpeg.bin"], "artifacts": "/home/user/workspace/tgc/challenges/lifecycle/artifacts/xor-header-xorientation"}
```
```
{"ts": "2026-12-02T23:28:24+0000", "stage": "exploit", "file": "schedule.png", "technique": "appended-data", "candidates": ["CTF{welcome_back_to_the_stack}"], "notes": ["carved 95 trailing bytes"], "artifacts": "/home/user/workspace/tgc/challenges/lifecycle/artifacts/appended-data-schedule"}
```
```
{"ts": "2026-12-02T23:28:24+0000", "stage": "exploit", "file": "Recipe.txt", "technique": "encoding-layers", "candidates": [], "notes": ["split 4 labeled layers", "layer 1: decoded base64", "layer 2: decoded hex", "layer 3: decoded hex", "layer 4: decoded hex"], "artifacts": "/home/user/workspace/tgc/challenges/lifecycle/artifacts/encoding-layers-Recipe"}
```
```
{"ts": "2026-12-02T23:28:24+0000", "stage": "exploit", "file": "locker_image.jpg", "technique": "metadata-fields", "candidates": ["CTF{1_d0nt_kn0w}"], "notes": ["1 metadata field(s) extracted to metadata.json"], "artifacts": "/home/user/workspace/tgc/challenges/lifecycle/artifacts/metadata-fields-locker_image"}
```