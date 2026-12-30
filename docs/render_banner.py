"""Regenerate the decorative README animation (requires Pillow and DejaVu fonts)."""
from PIL import Image, ImageDraw, ImageFont
from pathlib import Path
import math

OUT=Path(__file__).resolve().parents[1]/"assets"/"blindspot-signal.gif"
W,H=1000,340
BG="#0a111a"; PANEL="#111d2a"; LINE="#293a4b"; TEXT="#e7f2fa"
MUTED="#9baec2"; GREEN="#53e2b0"; RED="#fd8696"; AMBER="#f5bc74"
fontroot=Path("/usr/share/fonts/truetype/dejavu")
def font(size,bold=False,mono=False):
    f="DejaVuSansMono.ttf" if mono else "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
    try:return ImageFont.truetype(str(fontroot/f),size)
    except OSError:return ImageFont.load_default(size=size)
def write(d,xy,s,size,color=TEXT,bold=False,mono=False):
    d.text(xy,s,font=font(size,bold,mono),fill=color)
def frame(profile,i):
    im=Image.new("RGB",(W,H),BG);d=ImageDraw.Draw(im)
    # Subtle geometric grid on a solid, highly compressible background.
    for x in range(0,W,40):d.line((x,0,x,H),fill="#101b28")
    for y in range(0,H,40):d.line((0,y,W,y),fill="#101b28")
    d.rounded_rectangle((16,16,984,324),radius=20,fill=BG,outline=LINE,width=2)
    # Original radar mark, with a single slowly orbiting indicator.
    cx,cy=58,57
    for r in (11,20,28):d.ellipse((cx-r,cy-r,cx+r,cy+r),outline=GREEN,width=2)
    angle=i/9*2*math.pi
    dx=cx+24*math.cos(angle);dy=cy+24*math.sin(angle)
    d.line((cx,cy,dx,dy),fill=GREEN,width=2);d.ellipse((dx-3,dy-3,dx+3,dy+3),fill=GREEN)
    write(d,(102,38),"BLINDSPOT",25,TEXT,True,True)
    write(d,(103,69),"DETECTION ENGINEERING LAB  /  V2.0",11,MUTED,mono=True)
    write(d,(42,118),"Know what",46,TEXT,True)
    write(d,(42,173),"you can't see.",46,GREEN,True)
    write(d,(44,247),"Validate the evidence behind every detection.",16,MUTED)
    write(d,(44,278),"TELEMETRY  /  RULE TESTING  /  COVERAGE",12,MUTED,mono=True)

    x,y=550,33
    d.rounded_rectangle((x,y,967,307),radius=13,fill=PANEL,outline=LINE,width=2)
    write(d,(570,50),"DETECTION READINESS",12,MUTED,mono=True)
    data={"healthy":("100%","15 / 15","HEALTHY",GREEN),"degraded":("86.7%","13 / 15","DEGRADED",AMBER),"offline":("0%","0 / 15","OFFLINE",RED)}
    pct,ratio,status,col=data[profile]
    write(d,(570,71),pct,47,col,True)
    write(d,(815,82),status,13,col,True,True)
    write(d,(818,107),ratio+" ready",12,MUTED,mono=True)
    d.rounded_rectangle((570,143,946,151),radius=4,fill=LINE)
    fraction={"healthy":1,"degraded":13/15,"offline":0}[profile]
    if fraction:d.rounded_rectangle((570,143,570+int(376*fraction),151),radius=4,fill=col)
    for j,(name,abbr) in enumerate([("Windows Security","WIN"),("Sysmon","SYS"),("PowerShell","PS"),("DNS","DNS")]):
        yy=174+j*26
        live=profile!="offline" and not(profile=="degraded" and abbr=="DNS")
        c=GREEN if live else RED
        d.ellipse((572,yy+5,580,yy+13),fill=c)
        write(d,(590,yy),name,13,TEXT)
        # Moving pulses on live signals only.
        for k in range(9):
            xx=778+k*12
            active=(k-i)%9 in (0,1)
            d.rounded_rectangle((xx,yy+6,xx+7,yy+12),radius=2,fill=c if live and active else LINE)
        write(d,(898,yy), "FRESH" if live else "GAP",11,c,mono=True)
    # Scene marker (subtle, no strobing).
    for j,p in enumerate(("healthy","degraded","offline")):
        d.rounded_rectangle((858+j*30,290,878+j*30,293),radius=1,fill=col if p==profile else LINE)
    return im.quantize(colors=48,method=Image.Quantize.MEDIANCUT)

frames=[];durations=[]
for profile in ("healthy","degraded","offline"):
    for i in range(10):
        frames.append(frame(profile,i))
        durations.append(180 if i!=9 else 850)
OUT.parent.mkdir(parents=True,exist_ok=True)
frames[0].save(OUT,save_all=True,append_images=frames[1:],duration=durations,loop=0,optimize=True,disposal=1)
frames[13].convert("RGB").save("/tmp/blindspot-banner-preview.png")
print(OUT,OUT.stat().st_size)
