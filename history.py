
import csv
import os
from datetime import datetime

FILE_NAME = "email_history.csv"

def save_history(email, score, level, words):

    file_exists = os.path.exists(FILE_NAME)

    with open(FILE_NAME, "a", newline="", encoding="utf-8") as file:

        writer = csv.writer(file)

        if not file_exists:
            writer.writerow([
                "Date and Time",
                "Email",
                "Risk Score",
                "Risk Level",
                "Detected Words"
            ])

        writer.writerow([
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            email,
            score,
            level,
            ", ".join(words)
        ])
