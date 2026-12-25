from PIL import Image, ImageDraw, ImageFont


WIDTH, HEIGHT = 1200, 675
BG = "#0b1020"
PANEL = "#11182a"
PANEL_BORDER = "#26324d"
WHITE = "#f4f7ff"
MUTED = "#93a4c7"
CYAN = "#42d3ff"
GREEN = "#61dda3"
RED = "#ff6b81"
YELLOW = "#ffd166"


def font(size, bold=False):
    candidates = (
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
        if bold
        else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    )
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()


def rounded(draw, box, radius, fill, outline=None, width=1):
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def text(draw, xy, value, size, fill=WHITE, bold=False, anchor=None):
    draw.text(xy, value, font=font(size, bold), fill=fill, anchor=anchor)


def draw_frame(frame):
    image = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(image)

    text(draw, (48, 34), "CipherMesh MCP privacy firewall", 28, WHITE, True)
    text(draw, (48, 72), "Sensitive values never reach the AI tool", 18, MUTED)
    text(draw, (1152, 42), "LIVE", 16, GREEN, True, "ra")
    draw.ellipse((1128, 32, 1140, 44), fill=GREEN)

    left = (48, 116, 690, 594)
    right = (756, 116, 1152, 594)
    rounded(draw, left, 18, PANEL, PANEL_BORDER, 2)
    rounded(draw, right, 18, PANEL, PANEL_BORDER, 2)

    text(draw, (78, 144), "1  RAW PROMPT  →  MCP CALL", 20, CYAN, True)
    text(draw, (786, 144), "2  AI TOOL RECEIVES", 20, GREEN, True)

    prompt_y = 210
    lines = [
        ("Prompt:", "Update my KYC record."),
        ("Aadhaar:", "1234 5678 9012"),
        ("PAN:", "ABCDE1234F"),
        ("API key:", "sk_live_demo_51F4KEONLY"),
    ]
    for index, (label, value) in enumerate(lines):
        y = prompt_y + index * 58
        text(draw, (82, y), label, 17, MUTED, True)
        value_color = RED if index else WHITE
        text(draw, (212, y), value, 19, value_color, True)
        if index and frame >= index:
            text(draw, (212, y + 27), "●", 10, RED)

    text(draw, (82, 472), "POST /mcp  tools/call", 17, CYAN, True)
    rounded(draw, (82, 506, 656, 560), 10, "#0a0f1d", PANEL_BORDER, 1)
    text(draw, (98, 520), '{"jsonrpc":"2.0","method":"tools/call"}', 15, WHITE)

    scrubbed = frame >= 3
    y = 210
    received = [
        ("Prompt:", "Update my KYC record."),
        ("Aadhaar:", "[REDACT-AADHAAR]" if scrubbed else "1234 5678 9012"),
        ("PAN:", "[REDACT-PAN]" if scrubbed else "ABCDE1234F"),
        ("API key:", "[REDACT-API_KEY]" if scrubbed else "sk_live_demo_51F4KEONLY"),
    ]
    for index, (label, value) in enumerate(received):
        yy = y + index * 58
        text(draw, (790, yy), label, 17, MUTED, True)
        value_color = GREEN if scrubbed and index else (RED if index else WHITE)
        text(draw, (920, yy), value, 17, value_color, True)

    text(draw, (790, 472), "AI tool payload", 17, GREEN, True)
    rounded(draw, (790, 506, 1118, 560), 10, "#09141a", "#1f6f52", 1)
    status = "3 secrets scrubbed" if scrubbed else "Waiting for CipherMesh"
    text(draw, (806, 520), status, 15, GREEN if scrubbed else YELLOW, True)

    if frame >= 2:
        x = 706
        y = 330
        pulse = 12 if frame % 2 == 0 else 15
        draw.ellipse((x - pulse, y - pulse, x + pulse, y + pulse), fill="#163a50")
        draw.ellipse((x - 7, y - 7, x + 7, y + 7), fill=CYAN)
        text(draw, (723, 318), "SCRUB", 13, CYAN, True)

    if frame >= 4:
        rounded(draw, (486, 614, 714, 658), 18, "#10261d", "#2b7555", 1)
        text(draw, (600, 636), "SAFE TO SEND", 14, GREEN, True, "mm")

    return image


frames = []
for frame in range(6):
    frames.append(draw_frame(frame))

frames[0].save(
    "assets/ciphermesh-demo.gif",
    save_all=True,
    append_images=frames[1:],
    duration=[900, 800, 700, 1000, 900, 1200],
    loop=0,
    optimize=True,
)
