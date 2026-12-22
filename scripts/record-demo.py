"""Render the offline CLI walkthrough with Pillow and Noto Sans Mono."""
import json
from pathlib import Path
import subprocess
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
COMMAND = "mailops demo"
out = subprocess.check_output(
    ["cargo", "run", "--quiet", "--locked", "--offline", "--", "demo"],
    cwd=ROOT, text=True,
).splitlines()
regular = ImageFont.truetype("NotoSansMono-Regular.ttf", 25)
bold = ImageFont.truetype("NotoSansMono-Bold.ttf", 25)
small = ImageFont.truetype("NotoSansMono-Medium.ttf", 18)
width = round(regular.getlength("0"))
canvas = Image.new("RGB", (960, 510), "#0c121c")
draw = ImageDraw.Draw(canvas)
draw.rectangle((0, 0, 960, 56), fill="#182130")
for i, color in enumerate(["#ff8989", "#f9cc72", "#58d6a3"]):
    x = 26 + 26 * i
    draw.ellipse((x, 21, x+14, 35), fill=color)
draw.text((480, 28), "MailOps    /    Email as Code", anchor="mm",
          font=small, fill="#c6d3e3")
draw.text((36, 81), "$", font=bold, fill="#61e8c2")
frames, durations, events = [], [], []


def frame(text, duration, cursor=None):
    screen = canvas.copy()
    if cursor is not None:
        ImageDraw.Draw(screen).rectangle((cursor, 86, cursor+12, 112), fill="#61e8c2")
    events.append([round(sum(durations)/1000, 3), "o", text])
    frames.append(screen)
    durations.append(duration)


frame("$ ", 450, 66)
for i, char in enumerate(COMMAND):
    draw.text((66 + width*i, 81), char, font=bold, fill="#f4f8ff")
    frame(char, 80, 66 + width*(i+1))
frame("\r\n", 220)
for i, line in enumerate(out):
    y = 142 + 42*i
    if i == 0:
        draw.text((36, y), line, font=regular, fill="#afbed5")
    else:
        color = "#ffca78" if i >= 6 else "#61e8c2" if i == 5 else "#8fbfff"
        draw.text((36, y), line[:12], font=bold, fill=color)
        draw.text((36 + width*12, y), line[12:], font=regular, fill="#e8effa")
    frame(line + "\r\n", 660)
durations[-1] = 5200
events.append([round(sum(durations)/1000, 3), "o", "\r"])
frames[0].save(DOCS/"demo.gif", save_all=True, append_images=frames[1:],
               duration=durations, loop=0, optimize=True)
header = {"version": 2, "width": 62, "height": 11, "title": "MailOps offline demo"}
(DOCS/"demo.cast").write_text("".join(json.dumps(e)+"\n" for e in [header, *events]))
