homeBrew is a PE inspector which is capable of gathering general information about PE programs such as DLLs, exe, sys files without executing them. Placing all of the information collect into a formatted JSON file which can then be fed into AI systems for malware analysis purposes. Currently its unfinished and requires some changes such as full implementation of strings.

In its current state its CPU heavy like the SHA256 program which has a few performance issues. I will look into solutions to have the program use the GPU than the CPU.

Built with the assistance of AI ( Gemini Helium )

Read the Manual for more information

SHA256 Integrity Checker
My final project for my computer science class.
Created with minor assistance from Artificial Intelligence for various bug fixes and guides on how to use imported libraries (ctypes, json (specifics), hashlib, os)
AI also assisted with the error handling and administrative permissions. I was also given permission to use AI for the development of this project.
Specific model used was Gemini (Hydrogen).
Expect bugs and capability issues as this is a very simple yet effective tool.

ONLY WORKS ON WINDOWS

Musts:
1. The program must be running in administrative mode to be most effective
2. This works in the terminal and only requires running the file
3. There will be little to no updates to this program

Final Notes:
May update the baseline process to also use Thread Pool Executor because on larger directories it takes forever
Additionally you may get Windows Defender to trigger while using this program (Fair Warning)
