#!/usr/bin/env python3
from PIL import Image, ImageDraw, ImageFont
import os, textwrap, subprocess, json

BASE = os.path.expanduser('~/workspace/hackathons/agent-project')
OUT = os.path.join(BASE, 'preview/v5-slides')
os.makedirs(OUT, exist_ok=True)
W,H = 1920,1080
BG = (5,10,20)
BAND = (11,18,32)
BORDER = (38,50,77)
TEXT = (230,237,243)
MUTED = (157,178,213)
BLUE = (110,168,254)
RED = (255,107,107)

def font(size, bold=False):
    path = '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf' if bold else '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'
    return ImageFont.truetype(path, size)

def wrap_px(draw, text, fnt, max_w):
    words = text.split()
    lines=[]; cur=''
    for w in words:
        trial = (cur+' '+w).strip()
        if draw.textlength(trial, font=fnt) <= max_w:
            cur=trial
        else:
            if cur: lines.append(cur)
            cur=w
    if cur: lines.append(cur)
    return lines

def caption_band(img, caption):
    d = ImageDraw.Draw(img, 'RGBA')
    x0,y0,x1,y1 = 64,884,1856,1056
    d.rounded_rectangle([x0,y0,x1,y1], radius=18, fill=BAND+(242,), outline=BORDER+(255,), width=2)
    fnt = font(34)
    lines = wrap_px(d, caption, fnt, 1680)
    if len(lines) > 3:
        fnt = font(30)
        lines = wrap_px(d, caption, fnt, 1680)
    lh = int(fnt.size*1.28)
    total = lh*len(lines)
    y = y0 + (y1-y0-total)//2
    for line in lines:
        w = d.textlength(line, font=fnt)
        d.text(((W-w)/2, y), line, font=fnt, fill=TEXT)
        y += lh
    return img

def screenshot_slide(src, caption, outname):
    img = Image.new('RGB',(W,H),BG)
    shot = Image.open(src).convert('RGB')
    # Fit whole screenshot into reserved content area so captions never cover rows.
    max_w, max_h = 1760, 820
    shot.thumbnail((max_w,max_h), Image.LANCZOS)
    x=(W-shot.width)//2; y=28
    img.paste(shot,(x,y))
    caption_band(img,caption)
    img.save(os.path.join(OUT,outname))
    return outname

def title_slide(caption, outname, end=False):
    img = Image.new('RGB',(W,H),BG)
    d=ImageDraw.Draw(img)
    # top bar
    d.rounded_rectangle([64,48,1856,150], radius=18, fill=(19,28,48), outline=BORDER, width=2)
    d.text((96,72),'AegisOps — Autonomous Security Agent',font=font(42,True),fill=TEXT)
    d.text((96,118),'perceive → plan → act → verify',font=font(24),fill=MUTED)
    if not end:
        d.text((W//2,330),'AegisOps',font=font(120,True),fill=TEXT,anchor='mm')
        d.text((W//2,430),'Autonomous Security-Posture Agent',font=font(52,True),fill=BLUE,anchor='mm')
        d.text((W//2,510),'Finds. Prioritizes. Fixes. Verifies.',font=font(38),fill=MUTED,anchor='mm')
    else:
        d.text((W//2,300),'AegisOps',font=font(120,True),fill=TEXT,anchor='mm')
        d.text((W//2,400),'Security that runs itself.',font=font(56,True),fill=BLUE,anchor='mm')
        d.text((W//2,500),'github.com/2t2ot/aegisops',font=font(36),fill=MUTED,anchor='mm')
        d.text((W//2,560),'Live demo: 2t2ot.github.io/aegisops',font=font(32),fill=MUTED,anchor='mm')
    caption_band(img,caption)
    img.save(os.path.join(OUT,outname))
    return outname

def roadmap_slide(caption,outname):
    img=Image.new('RGB',(W,H),BG)
    d=ImageDraw.Draw(img)
    d.rounded_rectangle([64,48,1856,150], radius=18, fill=(19,28,48), outline=BORDER, width=2)
    d.text((96,72),'AegisOps — Autonomous Security Agent',font=font(42,True),fill=TEXT)
    d.text((96,118),'perceive → plan → act → verify',font=font(24),fill=MUTED)
    d.text((96,210),'What’s next',font=font(72,True),fill=TEXT)
    items=[('Posture score','Track drift over time'),('Drift alerts','Know when posture changes'),('One-click fix PRs','From finding to pull request')]
    y=330
    for title,sub in items:
        d.rounded_rectangle([96,y,1824,y+120],radius=16,fill=(19,28,48),outline=BORDER,width=2)
        d.text((140,y+24),title,font=font(40,True),fill=TEXT)
        d.text((140,y+74),sub,font=font(28),fill=MUTED)
        y+=150
    caption_band(img,caption)
    img.save(os.path.join(OUT,outname))
    return outname

slides=[
    ('00-title.png',5.019, lambda: title_slide('AegisOps — Autonomous Security-Posture Agent.','00-title.png')),
    ('01-seg1.png',15.416, lambda: screenshot_slide(f'{BASE}/screenshots/01-dashboard.png','Meet AegisOps, an autonomous security agent. Not another scanner: it finds, prioritizes, files the fix, and verifies closure.','01-seg1.png')),
    ('02-seg2.png',14.220, lambda: screenshot_slide(f'{BASE}/screenshots/01-dashboard.png','We point it at a demo shop with real-world mistakes: an exposed environment file, a public git folder, and no security headers.','02-seg2.png')),
    ('03-seg3.png',13.674, lambda: screenshot_slide(f'{BASE}/screenshots/02-agent-trace.png','Watch the loop: perceive with real tools, plan by severity and exposure, act by generating remediation artifacts.','03-seg3.png')),
    ('04-seg4.png',13.570, lambda: screenshot_slide(f'{BASE}/screenshots/03-findings.png','Two criticals first. Secrets and source code are publicly reachable. Every finding ships evidence, impact, and a concrete fix.','04-seg4.png')),
    ('05-seg5.png',12.130, lambda: screenshot_slide(f'{BASE}/screenshots/04-remediation-artifacts.png','The agent drafts the GitHub issues and the exact header snippets. A human approves. The agent does the legwork.','05-seg5.png')),
    ('06-seg6.png',13.848, lambda: screenshot_slide(f'{BASE}/screenshots/05-osv-audit.png','It also audits dependencies against the live OSV database. Here it catches known-vulnerable lodash and express versions.','06-seg6.png')),
    ('07-seg7.png',13.210, lambda: screenshot_slide(f'{BASE}/screenshots/06-verify-loop.png','After fixes, AegisOps re-checks and reports what actually closed. All nine findings resolved. The loop is the product.','07-seg7.png')),
    ('08-seg8.png',9.313, lambda: roadmap_slide('Posture score, drift alerts, one-click fix pull requests next.','08-seg8.png')),
    ('09-end.png',10.167, lambda: title_slide('AegisOps: security that runs itself. Try the live demo, explore the repository, and see the full loop in action.','09-end.png',end=True)),
]
for _,_,fn in slides: fn()
concat=os.path.join(OUT,'slides_concat.txt')
with open(concat,'w') as f:
    for name,dur,_ in slides:
        f.write(f"file '{name}'\n")
        f.write(f"duration {dur:.3f}\n")
    f.write(f"file '{slides[-1][0]}'\n")
print('slides built', OUT)
print('total', sum(d for _,d,_ in slides))
