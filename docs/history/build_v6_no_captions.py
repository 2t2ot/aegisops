#!/usr/bin/env python3
from PIL import Image, ImageDraw, ImageFont
import os
BASE=os.path.expanduser('~/workspace/hackathons/agent-project')
OUT=os.path.join(BASE,'preview/v6-slides'); os.makedirs(OUT,exist_ok=True)
W,H=1920,1080; BG=(5,10,20); TEXT=(230,237,243); MUTED=(157,178,213); BLUE=(110,168,254); BORDER=(38,50,77)
def font(size,bold=False):
    return ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf' if bold else '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',size)
def topbar(d):
    d.rounded_rectangle([64,48,1856,150],radius=18,fill=(19,28,48),outline=BORDER,width=2)
    d.text((96,72),'AegisOps — Autonomous Security Agent',font=font(42,True),fill=TEXT)
    d.text((96,118),'perceive → plan → act → verify',font=font(24),fill=MUTED)
def shot(src,out):
    Image.open(src).convert('RGB').resize((W,H),Image.LANCZOS).save(os.path.join(OUT,out))
def title(out,end=False):
    img=Image.new('RGB',(W,H),BG); d=ImageDraw.Draw(img); topbar(d)
    if not end:
        d.text((W//2,390),'AegisOps',font=font(130,True),fill=TEXT,anchor='mm')
        d.text((W//2,500),'Autonomous Security-Posture Agent',font=font(54,True),fill=BLUE,anchor='mm')
        d.text((W//2,590),'Finds. Prioritizes. Fixes. Verifies.',font=font(40),fill=MUTED,anchor='mm')
    else:
        d.text((W//2,350),'AegisOps',font=font(130,True),fill=TEXT,anchor='mm')
        d.text((W//2,460),'Security that runs itself.',font=font(58,True),fill=BLUE,anchor='mm')
        d.text((W//2,570),'github.com/2t2ot/aegisops',font=font(38),fill=MUTED,anchor='mm')
        d.text((W//2,630),'Live demo: 2t2ot.github.io/aegisops',font=font(34),fill=MUTED,anchor='mm')
    img.save(os.path.join(OUT,out))
def roadmap(out):
    img=Image.new('RGB',(W,H),BG); d=ImageDraw.Draw(img); topbar(d)
    d.text((96,220),'What’s next',font=font(76,True),fill=TEXT)
    items=[('Posture score','Track drift over time'),('Drift alerts','Know when posture changes'),('One-click fix PRs','From finding to pull request')]
    y=350
    for t,s in items:
        d.rounded_rectangle([96,y,1824,y+130],radius=16,fill=(19,28,48),outline=BORDER,width=2)
        d.text((140,y+26),t,font=font(42,True),fill=TEXT); d.text((140,y+80),s,font=font(30),fill=MUTED); y+=160
    img.save(os.path.join(OUT,out))
slides=[
('00-title.png',5.019,lambda:title('00-title.png')),
('01-seg1.png',15.416,lambda:shot(f'{BASE}/screenshots/01-dashboard.png','01-seg1.png')),
('02-seg2.png',14.220,lambda:shot(f'{BASE}/screenshots/01-dashboard.png','02-seg2.png')),
('03-seg3.png',13.674,lambda:shot(f'{BASE}/screenshots/02-agent-trace.png','03-seg3.png')),
('04-seg4.png',13.570,lambda:shot(f'{BASE}/screenshots/03-findings.png','04-seg4.png')),
('05-seg5.png',12.130,lambda:shot(f'{BASE}/screenshots/04-remediation-artifacts.png','05-seg5.png')),
('06-seg6.png',13.848,lambda:shot(f'{BASE}/screenshots/05-osv-audit.png','06-seg6.png')),
('07-seg7.png',13.210,lambda:shot(f'{BASE}/screenshots/06-verify-loop.png','07-seg7.png')),
('08-seg8.png',9.313,lambda:roadmap('08-seg8.png')),
('09-end.png',10.167,lambda:title('09-end.png',end=True)),
]
for _,_,fn in slides: fn()
with open(os.path.join(OUT,'slides_concat.txt'),'w') as f:
    for n,d,_ in slides:
        f.write(f"file '{n}'\n"); f.write(f"duration {d:.3f}\n")
    f.write(f"file '{slides[-1][0]}'\n")
# SRT caption track for YouTube (not burned in)
cues=[
(0.5,3.519,'AegisOps. Autonomous Security-Posture Agent.'),
(5.519,14.934,'Meet AegisOps, an autonomous security agent. Not another scanner: it finds, prioritizes, files the fix, and verifies closure.'),
(20.934,29.154,'We point it at a demo shop with real-world mistakes: an exposed environment file, a public git folder, and no security headers.'),
(35.155,42.828,'Watch the loop: perceive with real tools, plan by severity and exposure, act by generating remediation artifacts.'),
(48.834,56.404,'Two criticals first. Secrets and source code are publicly reachable. Every finding ships evidence, impact, and a concrete fix.'),
(62.410,68.541,'The agent drafts the GitHub issues and the exact header snippets. A human approves. The agent does the legwork.'),
(74.530,82.379,'It also audits dependencies against the live OSV database. Here it catches known-vulnerable lodash and express versions.'),
(88.377,95.587,'After fixes, AegisOps re-checks and reports what actually closed. All nine findings resolved. The loop is the product.'),
(101.587,108.913,'Posture score, drift alerts, one-click fix pull requests next. AegisOps: security that runs itself.'),
(110.413,117.483,'AegisOps: security that runs itself. Try the live demo, explore the repository, and see the full loop in action.'),
]
def ts(s):
    ms=int(round(s*1000)); h=ms//3600000; ms%=3600000; m=ms//60000; ms%=60000; sec=ms//1000; ms%=1000
    return f'{h:02d}:{m:02d}:{sec:02d},{ms:03d}'
with open(os.path.join(BASE,'aegisops-captions.srt'),'w') as f:
    for i,(a,b,t) in enumerate(cues,1):
        f.write(f'{i}\n{ts(a)} --> {ts(b)}\n{t}\n\n')
print('v6 slides + SRT built; total',sum(d for _,d,_ in slides))
