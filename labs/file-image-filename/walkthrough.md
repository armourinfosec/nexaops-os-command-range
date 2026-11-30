# Walkthrough — Image processing: injection through an uploaded file name

**Account:** `marcus.chen` (Operator) · **Feature:** Files, Files → Process · **Worker:** `media-worker-01` (Debian, dash, ImageMagick 7)

## 1. Use the feature normally

1. Open **Files** and upload any small PNG (for example `logo.png`) into a folder.
2. Open **Files → Process**, select the image, operation **Thumbnail**, and run it. A 128×128 PNG is
   produced and saved next to the original.
3. Try operation **Metadata**: the details panel shows ImageMagick `identify` output. The worker runs
   ImageMagick on your file.

## 2. The file name is input

NexaOps keeps the original upload name and the worker uses it as is:

```
cd /srv/agent/media && convert "uploads/<file name>" -resize 128x128 "output/<stem>_thumb.png"
```

The name is in double quotes, so `$(…)` still runs. The only restriction is that a file name cannot
contain `/`.

## 3. Upload a file with a crafted name

Browsers send the local file name, so either rename a local copy or change the multipart `filename` in
transit.

**Option A — proxy (Burp/ZAP):** upload `logo.png` on **Files** and change the request part to:

```
Content-Disposition: form-data; name="file"; filename="$(touch nexaops-proof).png"
```

**Option B — rename locally (Linux/macOS):**

```bash
cp logo.png '$(touch nexaops-proof).png'
```

then upload that file through the browser.

4. Open **Files → Process**, select the uploaded `$(touch nexaops-proof).png`, choose **Thumbnail**,
   and run it.
5. Processing fails (ImageMagick cannot find `uploads/.png`), but the substitution already ran: `touch`
   created `nexaops-proof` in the worker's working directory, `/srv/agent/media`. The lab is solved.

An equivalent name that breaks out of the quotes instead: `x";touch nexaops-proof;".png`.

## How completion is detected

After every operation, and when the Academy polls, the worker checks for `/srv/agent/media/nexaops-proof`
created after the last reset. A marker file is evidence of execution that does not depend on output.

## Try it in secure mode

Switch to **Secure**, then process the same uploaded file again. Processing succeeds and produces a
thumbnail. No marker is created, because the name is never used on a command line.

## Why the fix works

The secure implementation writes the upload under a random UUID name and processes it with Pillow
(`Image.open` / `thumbnail` / `save`) in-process. The user-supplied name is stored only as metadata. No
external program is involved, so file names cannot affect execution.
