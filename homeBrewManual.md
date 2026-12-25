homeBrew is executed using the terminal and python. Pass in the filepath of the directory or file you wish to be analyzed
Then use the built in flags to customize the scanning process. (--help and -h are also an option)
--json (Default: false) Output is place into a JSON
--out (Default: None) outputs as a JSONL record to OUT and creates a parent directory if needed
--workers (Default: int: None) Max amount of workers used by ThreadPoolExecutor
-r --recursive (Default: False) Scans subfolders when a directory is passed
--min-str-len (Default: int : 4) Minimum length for a string to be printed
--max-strings (Default: int : 0 (No limit)) Maximum number of strings recorded
--no-strings (Default: False) Skips the string scanning process (Advised for performance)
Note: All information within JSON files will be printed to a single line, just CRTL A and paste it into a
notepad to see the information better. This program is intended to be used as files to be fed into an AI for
malware analysis