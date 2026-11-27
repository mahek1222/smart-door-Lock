# smart-door-Lock
<h1 align="center">🚪 Smart Door Lock</h1> <p align="center"> <b>Face Recognition 🧠 + Telegram OTP 🔐 </p>
📖 About the Project

Smart Door Lock is a web-based access control system built with Python, Flask and an ESP32. A visitor can unlock the door in two ways:

🙂 Face recognition: the camera image is compared with the owner's saved photos.
🔑 Password + OTP: a correct password sends a one-time code to the owner's Telegram, and the door opens only after the code is entered.

When the check succeeds, the ESP32 turns a servo motor to open the door and locks it again after 5 seconds. Every failed attempt, such as an unknown face, a wrong password or a wrong OTP, sends an instant Telegram alert to the owner.


✨ Features
	
🧠	Face recognition with face_recognition (dlib): HOG detector + ResNet model, 128-number embeddings, match threshold 0.5

🔐	Password + 6-digit OTP, valid for 5 minutes and usable only once, delivered through Telegram

🚨	Telegram alerts for unknown faces (with the visitor's photo), wrong passwords, wrong OTPs and lockouts

🛡️	Attempt limits and timed lockouts against guessing

📡	Token-protected commands to the ESP32 over Wi-Fi

⏱️	Servo re-locks automatically after 5 seconds, even if the PC is off

🌗	Responsive interface with light and dark themes
