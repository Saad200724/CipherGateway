import urllib.request
import urllib.error
import json
import io
from PIL import Image, ImageDraw

print("=== TEST 1: Health & Status ===")
with urllib.request.urlopen("http://127.0.0.1:8000/health") as r:
    print("Health:", r.read().decode())

print("\n=== TEST 2: Process Prompt Alias (/api/process) with CORS ===")
data = json.dumps({"prompt": "Patient Rahim Uddin Smart NID 1994123456789 and mobile 01711223344"}).encode()
req = urllib.request.Request(
    "http://127.0.0.1:8000/api/process",
    data=data,
    headers={"Content-Type": "application/json", "Origin": "https://chatgpt.com"}
)
with urllib.request.urlopen(req) as r:
    print("CORS Origin Header:", r.headers.get("Access-Control-Allow-Origin"))
    res = json.loads(r.read().decode())
    print("Masked Text:", res["masked_text"])
    print("Mask Count:", res["masking_count"])
    print("Session ID:", res["session_id"])

print("\n=== TEST 3: Optical PII Redaction Image (/api/gateway/process-image) ===")
# Create test image with NID & Card text
img = Image.new("RGB", (450, 120), (255, 255, 255))
draw = ImageDraw.Draw(img)
draw.text((20, 20), "NID: 1994123456789", fill=(0, 0, 0))
draw.text((20, 60), "Card: 4111222233334444", fill=(0, 0, 0))
buf = io.BytesIO()
img.save(buf, format="PNG")
img_bytes = buf.getvalue()

boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW"
body = (
    f"--{boundary}\r\n"
    f"Content-Disposition: form-data; name=\"file\"; filename=\"user_id_card.png\"\r\n"
    f"Content-Type: image/png\r\n\r\n"
).encode("latin1") + img_bytes + f"\r\n--{boundary}--\r\n".encode("latin1")

req2 = urllib.request.Request(
    "http://127.0.0.1:8000/api/gateway/process-image",
    data=body,
    headers={
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "Origin": "https://gemini.google.com"
    }
)
with urllib.request.urlopen(req2) as r:
    print("CORS Origin Header:", r.headers.get("Access-Control-Allow-Origin"))
    print("X-Cipher-Redacted:", r.headers.get("X-Cipher-Redacted"))
    print("X-Cipher-Redaction-Count:", r.headers.get("X-Cipher-Redaction-Count"))
    redacted_data = r.read()
    print("Redacted Image Bytes Length:", len(redacted_data))

print("\n=== TEST 4: NCII / Explicit Content Shield (Expected 403) ===")
# Test image flagged by explicit filename and content
explicit_body = (
    f"--{boundary}\r\n"
    f"Content-Disposition: form-data; name=\"file\"; filename=\"intimate_nude_photo.png\"\r\n"
    f"Content-Type: image/png\r\n\r\n"
).encode("latin1") + img_bytes + f"\r\n--{boundary}--\r\n".encode("latin1")

req3 = urllib.request.Request(
    "http://127.0.0.1:8000/api/gateway/process-image",
    data=explicit_body,
    headers={
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "Origin": "chrome-extension://hlncgckkdfkmfgjkkodifm"
    }
)
try:
    with urllib.request.urlopen(req3) as r:
        print("Unexpected 200 response:", r.status)
except urllib.error.HTTPError as e:
    print("HTTP Status Code:", e.code)
    print("Detail:", e.read().decode())
