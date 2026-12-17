from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import json
import os
import sys
import time
import traceback

chunkSize = 65536
scriptDir = os.path.dirname(os.path.abspath(__file__))
baselineDir = os.path.join(scriptDir, "baselines")
defaultTestDir = os.path.join(scriptDir, "TestingFolder")

ignoredDirs = {
    "$recycle.bin",
    "system volume information",
    "recovery",
    "windowsapps",
    "temp",
    "tmp",
}

ignoredFiles = {
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log",
    "dumpstack.log.tmp",
    "ntuser.dat",
}

def getBaselinePath (directory: str) -> str:
    os.makedirs(baselineDir, exist_ok=True)
    absDir = os.path.normcase(os.path.abspath(directory))
    folderName = os.path.basename(absDir) or "root"
    pathID = hashlib.sha256(absDir.encode("utf-8")).hexdigest()[:12]
    return os.path.join(baselineDir, f"{folderName}_{pathID}.json")

def hashCalculate(filepath: str) -> str | None:
    hash = hashlib.sha256()
    try:
        with open (filepath, "rb") as f:
            while chunk := f.read(chunkSize):
                hash.update(chunk)
            return hash.hexdigest()
    except (PermissionError, OSError):
        return None

def fileCollection(directory: str, absBaseline: str) -> tuple[list[str], int]:
    filePaths: list[str] = []
    skippedDirectory = 0
    def collect(currentDir: str) -> None:
        nonlocal skippedDirectory
        try:
            with os.scandir(currentDir) as entries:
                for entry in entries:
                    nameLower = entry.name.lower()
                    if entry.is_dir(follow_symlinks=False):
                        if nameLower not in ignoredDirs:
                            collect(entry.path)
                    elif entry.is_file(follow_symlinks=False):
                        if(
                            nameLower not in ignoredFiles 
                            and not nameLower.startswith("ntuser.dat")
                            and os.path.abspath(entry.path) != absBaseline
                        ):
                            filePaths.append(entry.path)
        except (PermissionError, OSError):
            skippedDirectory += 1
    collect(directory)
    return filePaths, skippedDirectory

def directoryScan (directory: str, baselinePath: str) -> dict[str,str]:
    absBaseline = os.path.abspath(baselinePath)
    allFiles, skippedDirectory = fileCollection(directory, absBaseline)
    currentFiles: dict[str,str] = {}
    skippedFiles = 0
    with ThreadPoolExecutor() as executor:
        hashes = executor.map(hashCalculate, allFiles)
        for fullPath, fileHash in zip(allFiles, hashes):
            if fileHash:
                relPath = os.path.relpath(fullPath, directory)
                currentFiles[relPath] = fileHash
            else:
                skippedFiles += 1
    if skippedDirectory or skippedFiles:
        print(f"Skipped {skippedDirectory} protected folder and {skippedFiles} locked files")
    return currentFiles

def baseline(directory: str, baselinePath: str) -> None:
    print("Creating baseline for '{directory}' . . .")
    start = time.perf_counter()
    baselineData = directoryScan(directory, baselinePath)
    with open(baselinePath, "w", encoding="utf-8") as file:
        json.dump(baselineData, file, indent=4)
        elapsed = time.perf_counter() - start
        print(f"Baseline has been saved to '{baselinePath}' ({len(baselineData)}) files saved")

def integrityCheck(directory: str, baselinePath: str) -> None:
    if not os.path.exists(baselinePath):
        print("No baseline found: ")
        return
    start = time.perf_counter()
    with open(baselinePath, "r", encoding="utf-8") as file:
        baselineData = json.load(file)
    currentData = directoryScan(directory, baselinePath)
    baselinePaths = set(baselineData.keys())
    currentPaths = set(currentData.keys())
    added = currentPaths - baselinePaths
    deleted = baselinePaths - currentPaths
    same = baselinePaths & currentPaths
    mutated = [path for path in same if baselineData[path] != currentData[path]]
    elapsed = time.perf_counter() - start
    if not (added or deleted or mutated):
        print(f"Everything is okay! ({len(currentData)}) files checked in {elapsed:.2f}s")
        return
    for path in sorted(mutated):
        print(f"[Mutated] {path}")
    for path in sorted(added):
        print(f"[Added] {path}")
    for path in sorted(deleted):
        print(f"[Deleted] {path}")

def selectDirectory() -> str | None:
    rawPath = input("\nEnter the directory that you wish to scan (Press Enter to use the Test)")
    directory = rawPath.strip('"').strip("'") or defaultTestDir
    if len(directory) == 2 and directory[1] == ":":
        directory += "\\"
    if not os.path.exists(directory):
        create = input(f"{directory} does not exist. Do you want to make one? (y/n): ")
        if create == "y":
            os.makedirs(directory, exist_ok=True)
            print("New directory has been created")
            return directory
        return None
    if not os.path.isdir(directory):
        print(f"{directory} is not a directory. Probably a file")
        return None
    return directory

def main() -> None:
    print("SHA256 Authenticator Project")
    directory = selectDirectory()
    if not directory:
        return
    baselinePath = getBaselinePath(directory)
    while True:
        print("\n----------------------------------------")
        print(f"Target: {os.path.abspath(directory)}")
        print(f"Baseline: {baselinePath}")
        print(" 1. Create a new Baseline")
        print(" 2. Compare hashes")
        print(" 3. Switch directory")
        print(" 4. Exit")
        choice = input("Choose (1-4): ").strip()
        match choice:
            case "1":
                baseline(directory, baselinePath)
            case"2":
                integrityCheck(directory, baselinePath)
            case"3":
                newDir = selectDirectory()
                if newDir:
                    directory = newDir
                    baselinePath = getBaselinePath()
            case"4":
                print("Exiting . . .")
                break
            case _:
                print("invalid")

def isAdmin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAdmin())
    except AttributeError:
        return False

if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError) : 
        print("\n! Input interrupted by user !")
    except Exception:
        traceback.print_exc()
    finally:
        try:
            input("\nPress Enter to exit . . .")
        except (KeyboardInterrupt, EOFError):
            pass
else:
    scriptPath = os.path.abspath(__file__)
    param = f'"{scriptPath}"'
    result = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, param, scriptDir, 1
    )
    if result <= 32:
        print(f"Elevated failed. (Code: {result})")
