
import tkinter as tk
from tkinter import scrolledtext, messagebox
from detector import analyze_email
from history import save_history


# Main application window
root = tk.Tk()
root.title("Phishing Email Detection System")
root.geometry("850x700")
root.configure(bg="#F1F5F9")
root.minsize(650, 600)


# Colors
NAVY = "#142D4E"
BLUE = "#2563EB"
WHITE = "#FFFFFF"
GRAY = "#64748B"


# Heading
header = tk.Frame(root, bg=NAVY, height=100)
header.pack(fill="x")

tk.Label(
    header,
    text="PHISHING EMAIL DETECTION SYSTEM",
    font=("Arial", 19, "bold"),
    fg=WHITE,
    bg=NAVY
).pack(pady=(20, 5))

tk.Label(
    header,
    text="Cybersecurity Email Analysis Tool",
    font=("Arial", 10),
    fg="#CBD5E1",
    bg=NAVY
).pack()


# Main content
main_frame = tk.Frame(root, bg="#F1F5F9")
main_frame.pack(fill="both", expand=True, padx=25, pady=18)


# Instructions
tk.Label(
    main_frame,
    text="Enter Email Content",
    font=("Arial", 13, "bold"),
    bg="#F1F5F9",
    fg=NAVY
).pack(anchor="w", pady=(0, 8))


# Email input box
email_box = scrolledtext.ScrolledText(
    main_frame,
    height=7,
    font=("Arial", 11),
    wrap=tk.WORD,
    relief="solid",
    bd=1
)
email_box.pack(fill="x", pady=(0, 12))


# Result area
tk.Label(
    main_frame,
    text="Analysis Results",
    font=("Arial", 13, "bold"),
    bg="#F1F5F9",
    fg=NAVY
).pack(anchor="w", pady=(5, 8))


result_frame = tk.Frame(
    main_frame,
    bg=WHITE,
    bd=1,
    relief="solid"
)
result_frame.pack(fill="both", expand=True)


score_label = tk.Label(
    result_frame,
    text="Risk Score: -- / 100",
    font=("Arial", 16, "bold"),
    bg=WHITE,
    fg=NAVY
)
score_label.pack(pady=(12, 4))


level_label = tk.Label(
    result_frame,
    text="Risk Level: Waiting for analysis",
    font=("Arial", 13, "bold"),
    bg=WHITE,
    fg=GRAY
)
level_label.pack(pady=4)


details_box = scrolledtext.ScrolledText(
    result_frame,
    height=10,
    font=("Arial", 10),
    wrap=tk.WORD,
    state="disabled",
    relief="flat",
    bg=WHITE
)
details_box.pack(fill="both", expand=True, padx=12, pady=10)


# Analyze function
def analyze():

    email = email_box.get("1.0", tk.END).strip()

    if not email:
        messagebox.showwarning(
            "Input Required",
            "Please enter an email message first."
        )
        return

    result = analyze_email(email)
    save_history(
    email,
    result["score"],
    result["level"],
    result["words"]
)

    score_label.config(
        text=f"Risk Score: {result['score']} / 100"
    )

    level = result["level"]

    if level == "HIGH RISK":
        level_label.config(
            text="Risk Level: HIGH RISK",
            fg="#DC2626"
        )

    elif level == "SUSPICIOUS":
        level_label.config(
            text="Risk Level: SUSPICIOUS",
            fg="#D97706"
        )

    else:
        level_label.config(
            text="Risk Level: LOW RISK",
            fg="#15803D"
        )

    # Display analysis details
    details = ""

    details += "SUSPICIOUS WORDS:\n"

    if result["words"]:
        for word in result["words"]:
            details += "- " + word + "\n"
    else:
        details += "No known suspicious words found.\n"

    details += "\nURLS FOUND:\n"

    if result["urls"]:
        for url in result["urls"]:
            details += "- " + url + "\n"
    else:
        details += "No URLs found.\n"

    details += "\nURL WARNINGS:\n"

    if result["warnings"]:
        for warning in result["warnings"]:
            details += "- " + warning + "\n"
    else:
        details += "No URL warning indicators found.\n"

    details += "\nRECOMMENDATION:\n"

    if level == "HIGH RISK":
        details += (
            "Do not click suspicious links or share "
            "personal information. Verify through "
            "an official channel."
        )

    elif level == "SUSPICIOUS":
        details += (
            "Be careful. Verify the sender and "
            "website independently."
        )

    else:
        details += (
            "No known warning indicators were found. "
            "Still verify the sender before trusting "
            "the email."
        )

    details_box.config(state="normal")
    details_box.delete("1.0", tk.END)
    details_box.insert(tk.END, details)
    details_box.config(state="disabled")


# Clear function
def clear_fields():

    email_box.delete("1.0", tk.END)

    score_label.config(
        text="Risk Score: -- / 100"
    )

    level_label.config(
        text="Risk Level: Waiting for analysis",
        fg=GRAY
    )

    details_box.config(state="normal")
    details_box.delete("1.0", tk.END)
    details_box.config(state="disabled")


def view_history():
    import csv
    import os
    from tkinter import Toplevel, ttk

    filename = "email_history.csv"

    if not os.path.exists(filename):
        messagebox.showinfo("History", "No analysis history found.")
        return

    window = Toplevel(root)
    window.title("Email Analysis History")
    window.geometry("750x400")

    columns = ("Date", "Risk Score", "Risk Level", "Detected Words")

    table = ttk.Treeview(
        window,
        columns=columns,
        show="headings"
    )

    for column in columns:
        table.heading(column, text=column)
        table.column(column, width=160)

    table.pack(fill="both", expand=True)

    with open(filename, "r", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        for row in reader:
            table.insert(
                "",
                "end",
                values=(
                    row["Date and Time"],
                    row["Risk Score"],
                    row["Risk Level"],
                    row["Detected Words"]
                )
            )

# Buttons
button_frame = tk.Frame(main_frame, bg="#F1F5F9")
button_frame.pack(pady=12)

tk.Button(
    button_frame,
    text="ANALYZE EMAIL",
    command=analyze,
    bg=BLUE,
    fg=WHITE,
    font=("Arial", 11, "bold"),
    padx=20,
    pady=10,
    relief="flat",
    cursor="hand2"
).pack(side="left", padx=8)

tk.Button(
    button_frame,
    text="CLEAR",
    command=clear_fields,
    bg="#475569",
    fg=WHITE,
    font=("Arial", 11, "bold"),
    padx=20,
    pady=10,
    relief="flat",
    cursor="hand2"
).pack(side="left", padx=8)

tk.Button(
    button_frame,
    text="VIEW HISTORY",
    command=view_history,
    bg="#0F766E",
    fg=WHITE,
    font=("Arial", 11, "bold"),
    padx=20,
    pady=10,
    relief="flat",
    cursor="hand2"
).pack(side="left", padx=8)


# Footer
tk.Label(
    root,
    text="Educational tool | Rule-based phishing analysis",
    font=("Arial", 9),
    bg="#F1F5F9",
    fg=GRAY
).pack(pady=(0, 10))


# Start application
root.mainloop()
