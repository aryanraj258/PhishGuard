import tkinter as tk
from tkinter import ttk, messagebox
from detector import check_url
from report import generate_pdf
from history import save_scan, load_history

BG = "#0B1120"
CARD = "#151F32"
BLUE = "#3978F6"
WHITE = "#F1F5F9"
MUTED = "#94A3B8"
latest_result = None  # Global variable to store the latest scan result
root = tk.Tk()
root.title("PhishGuard | Security Analyzer")
root.geometry("900x680")
root.minsize(750, 600)
root.configure(bg=BG)

# Header
header = tk.Frame(root, bg=BG)
header.pack(fill="x", padx=35, pady=25)

tk.Label(
    header, text="🛡 PhishGuard",
    font=("Arial", 25, "bold"),
    bg=BG, fg=WHITE
).pack(side="left")

tk.Label(
    header, text="URL SECURITY ANALYZER",
    font=("Arial", 10, "bold"),
    bg=BG, fg=BLUE
).pack(side="right", pady=12)

# Subtitle
tk.Label(
    root,
    text="Detect suspicious URLs before you trust them.",
    font=("Arial", 12),
    bg=BG, fg=MUTED
).pack(anchor="w", padx=38)

# Scanner Card
scanner = tk.Frame(root, bg=CARD)
scanner.pack(fill="x", padx=35, pady=25)

tk.Label(
    scanner, text="Website URL Scanner",
    font=("Arial", 17, "bold"),
    bg=CARD, fg=WHITE
).pack(anchor="w", padx=25, pady=(22, 8))

tk.Label(
    scanner, text="Enter the URL you want to analyze",
    font=("Arial", 10),
    bg=CARD, fg=MUTED
).pack(anchor="w", padx=25)

url_entry = tk.Entry(
    scanner,
    font=("Arial", 13),
    bg="#202D43",
    fg=WHITE,
    insertbackground=WHITE,
    relief="flat"
)
url_entry.pack(fill="x", padx=25, pady=15, ipady=12)

# Result Card
result_card = tk.Frame(root, bg=CARD)
result_card.pack(fill="both", expand=True, padx=35, pady=(0, 20))

tk.Label(
    result_card,
    text="SCAN RESULTS",
    font=("Arial", 11, "bold"),
    bg=CARD, fg=MUTED
).pack(anchor="w", padx=25, pady=(20, 12))

status_label = tk.Label(
    result_card,
    text="READY TO SCAN",
    font=("Arial", 22, "bold"),
    bg=CARD, fg=BLUE
)
status_label.pack(pady=5)

score_label = tk.Label(
    result_card,
    text="Risk Score: -- / 100",
    font=("Arial", 15, "bold"),
    bg=CARD, fg=WHITE
)
score_label.pack(pady=5)

domain_label = tk.Label(
    result_card,
    text="Domain: --",
    font=("Arial", 10),
    bg=CARD, fg=MUTED
)
domain_label.pack(pady=5)

tk.Label(
    result_card,
    text="DETECTION DETAILS",
    font=("Arial", 10, "bold"),
    bg=CARD, fg=MUTED
).pack(anchor="w", padx=25, pady=(20, 5))

details_label = tk.Label(
    result_card,
    text="Your scan results will appear here.",
    font=("Arial", 10),
    bg=CARD, fg=WHITE,
    justify="left",
    wraplength=700
)
details_label.pack(anchor="w", padx=25, pady=10)

# Scan Function
def scan_url():

    global latest_result

    url = url_entry.get().strip()

    if not url:
        messagebox.showwarning(
            "Input Required",
            "Please enter a URL first."
        )
        return

    result = check_url(url)

    if result["risk"] == "Invalid":
        messagebox.showerror(
            "Invalid URL",
            "Please enter a valid website URL."
        )
        return

    # Store latest scan result
    latest_result = result

    # Save scan history
    save_scan(result)

    score = result["score"]

    if score >= 50:
        status_label.config(
            text="HIGH RISK",
            fg="#F87171"
        )
    elif score >= 25:
        status_label.config(
            text="MEDIUM RISK",
            fg="#FBBF24"
        )
    else:
        status_label.config(
            text="LOW RISK",
            fg="#4ADE80"
        )

    score_label.config(
        text=f"Risk Score: {score} / 100"
    )

    domain_label.config(
        text=f"Domain: {result['domain']} | Protocol: {result['protocol']}"
    )

    details = "\n".join(
        "• " + reason
        for reason in result["reasons"]
    )

    details_label.config(text=details)

def download_report():

    if latest_result is None:
        messagebox.showwarning(
            "No Scan Found",
            "Please scan a URL first."
        )
        return

    try:
        file_path = generate_pdf(latest_result)

        messagebox.showinfo(
            "Report Generated",
            f"PDF report saved successfully!\n\n{file_path}"
        )

    except Exception as error:
        messagebox.showerror(
            "Report Error",
            str(error)
        )

# History Window
def show_history():

    records = load_history()

    window = tk.Toplevel(root)
    window.title("PhishGuard - Scan History")
    window.geometry("800x450")
    window.configure(bg=BG)

    tk.Label(
        window,
        text="Scan History",
        font=("Arial", 22, "bold"),
        bg=BG, fg=WHITE
    ).pack(pady=20)

    columns = ("date", "domain", "score", "risk")

    table = ttk.Treeview(
        window,
        columns=columns,
        show="headings"
    )

    for col, title in zip(
        columns,
        ["Date & Time", "Domain", "Score", "Risk"]
    ):
        table.heading(col, text=title)

    table.column("date", width=170)
    table.column("domain", width=260)
    table.column("score", width=100)
    table.column("risk", width=150)

    table.pack(fill="both", expand=True, padx=20, pady=15)

    for record in reversed(records):
        table.insert(
            "",
            "end",
            values=(
                record.get("date", ""),
                record.get("domain", ""),
                record.get("score", 0),
                record.get("risk", "")
            )
        )

    if not records:
        tk.Label(
            window,
            text="No scan history available.",
            bg=BG, fg=MUTED
        ).pack(pady=10)


# Buttons
buttons = tk.Frame(root, bg=BG)
buttons.pack(pady=(0, 25))

tk.Button(
    buttons,
    text="SCAN URL",
    command=scan_url,
    bg=BLUE,
    fg=WHITE,
    font=("Arial", 11, "bold"),
    relief="flat",
    padx=35,
    pady=12,
    cursor="hand2"
).pack(side="left", padx=10)

tk.Button(
    buttons,
    text="SCAN HISTORY",
    command=show_history,
    bg="#26354E",
    fg=WHITE,
    font=("Arial", 11, "bold"),
    relief="flat",
    padx=25,
    pady=12,
    cursor="hand2"
).pack(side="left", padx=10)

tk.Button(
    buttons,
    text="PDF REPORT",
    command=download_report,
    bg="#15803D",
    fg=WHITE,
    font=("Arial", 11, "bold"),
    relief="flat",
    padx=25,
    pady=12,
    cursor="hand2"
).pack(side="left", padx=10)

tk.Label(
    root,
    text="PhishGuard v2.0 | Python Security Project",
    bg=BG, fg="#64748B",
    font=("Arial", 9)
).pack(pady=(0, 12))

root.mainloop()