import argparse
import hashlib
from datetime import datetime, timezone
from pathlib import Path
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import re
#requires a pip install NEEDS IT!
import pefile

PEFormats = {
        0x10B: "PE32 (32-bit)",
        0x20B: "PE32+ (64-bit)",
    }

memExecute = 0x20000000
memRead = 0x40000000
memWrite = 0x80000000
peExtensions = {".exe", ".dll", ".sys"}

def main() -> None:
    args = parseArgs()
    if args.workers is not None and args.workers < 1:
        print("Error: --workers must be 1 or greater", file=sys.stderr)
        sys.exit(1)
    if args.min_str_len < 1:
        print("Error: --min-str-len must be 1 or greater", file=sys.stderr)
        sys.exit(1)
    if args.max_strings < 0:
        print("Error: --max-strings must be 0 or greater", file=sys.stderr)
        sys.exit(1)
    outPath = Path(args.out).expanduser() if args.out else None
    exitCode = 0
    targets, pathErrors = collectTargets(args.filepaths, args.recursive)
    succeed = 0
    failed = 0
    for err in pathErrors:
        print(f"Error: {err}", file=sys.stderr)
        failed += 1
        exitCode = 1
    if not targets:
        if not pathErrors:
            print("Error: No matching PE files found", file=sys.stderr)
            exitCode = 1
        sys.exit(exitCode)
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        data = [executor.submit(analyzeFile, rawPath, args.min_str_len, args.max_strings, not args.no_strings) for rawPath in targets]
        for data in as_completed(data):
            result = data.result()
            if not result["ok"]:
                print(f"Error: {result['error']}", file=sys.stderr)
                exitCode = 1
                failed +=1
                continue
            report = result["report"]
            if outPath is not None:
                try:
                    appendJSON(outPath, report)
                except (PermissionError, OSError) as err:
                    print(f"Error: Could not write to '{outPath}' ({err})", file=sys.stderr)
                    exitCode = 1
                    failed += 1
                    continue
            if args.json:
                if len(targets) == 1:
                    print(json.dumps(report, indent=2))
                else:
                    print(json.dumps(report, separators=(",", ":")))
            elif outPath is None:
                printSummary(report)
            else:
                print(f"Saved: {report['file']['name']} --> {outPath}")
            succeed += 1
    if outPath is not None or len(targets) > 1:
                destination = sys.stderr if args.json else sys.stdout
                print(f"Batch complete: {succeed} successes and {failed} failures", file=destination)
    sys.exit(exitCode)

def hashCalculate(path: Path) -> str:
    with path.open("rb") as file:
        fileHash = hashlib.file_digest(file, "sha256")
    return fileHash.hexdigest()
    
def parseArgs() -> argparse.Namespace:
    parse = argparse.ArgumentParser(description="Looks at PE Windows Headers")
    parse.add_argument("filepaths", nargs="+", help="Provide a .exe or .dll file for inspection")
    parse.add_argument("--json", action="store_true", help="Changes the output json")
    parse.add_argument("--out", help="Append full scan reports in JSON format")
    parse.add_argument("--workers", type=int, default=None, help="Max number worker threads for process")
    parse.add_argument("-r", "--recursive", action="store_true", help="Scan subfolders recursively when a directory path is provided")
    parse.add_argument("--min-str-len",type=int, default=4, help="Minimum length for a string to be printed")
    parse.add_argument("--max-strings", type=int, default=0, help="max unique strings saved per type, 0 is for unlimited")
    parse.add_argument("--no-strings",action="store_true",help="Disables string collection")
    return parse.parse_args()

def analyzeFile (rawPath:str, minStringLen: int=4, maxStrings: int = 0, includeStrings: bool = True) -> dict[str,object]:
    target = Path(rawPath).expanduser()
    if not target.is_file():
        return{
            "ok": False,
            "path": rawPath,
            "error": f" {target} does not exist or isn't a file"
        }
    try:
        size = target.stat().st_size
        digest = hashCalculate(target)
    except (PermissionError, OSError) as err:
        return {
            "ok": False,
            "path": rawPath,
            "error": f" {str(err)}"
        }
    pe = None
    try:
        pe = pefile.PE(str(target), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]
            ]
        )
        metaData = getMetadata(pe,size)
        sections = getSections(pe)
        imports = getImports(pe)
        exports = getExports(pe)
    except pefile.PEFormatError as err:
        return {
            "ok": False,
            "path": rawPath,
            "error": f" {target} is not in a valid PE format ({err})"
        }
    except (PermissionError, OSError) as err:
        return {
            "ok": False,
            "path": rawPath,
            "error": f" {target} encountered a permission or OS error ({err})"
        }
    finally:
        if pe is not None:
            pe.close()
    strings: dict[str,object] | None = None
    if includeStrings:
        try:
            strings = getStrings(target, minStringLen, maxStrings)
        except (PermissionError, OSError) as err:
            return{
                "ok": False,
                "path": rawPath,
                "error": f"{target} could not be read for strings ({err})"
            }
    flags = getFlags(metaData, sections, imports, exports)
    report = {
        "scannedTimeUTC": datetime.now(timezone.utc).isoformat(),
        "file": {
            "name": target.name,
            "path": str(target.resolve()),
            "sizeBytes": size,
            "sha256": digest,
        },
        "metadata": metaData,
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "summary": {
            "sectionCount": len(sections),
            "importedDllCount": len(imports),
            "importedFunctionCount": sum(dll["functionLength"] for dll in imports),
            "exportCount": len(exports),
            "flagCount": len(flags),
            "asciiStringCount": strings["asciiCount"] if strings is not None else 0,
            "utf16StringCount": strings["utf16Count"] if strings is not None else 0,
            },
        "warningFlags": flags,
        "strings": strings
        }
    return {"ok": True, 
            "path": str(target.resolve()),
            "report": report,
            }

def collectTargets(rawPaths: list[str], recursive: bool) -> tuple[list[str], list[str]]:
    targets: list[str] = []
    errors: list[str] = []
    seen: set[Path] = set()
    for rawPath in rawPaths:
        path = Path(rawPath).expanduser()
        if path.is_file():
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                targets.append(str(path))
        elif path.is_dir():
            iteration = path.rglob("*") if recursive else path.iterdir()
            try:
                for item in iteration:
                    if item.is_file() and item.suffix.lower() in peExtensions:
                        resolved = item.resolve()
                        if resolved not in seen:
                            seen.add(resolved)
                            targets.append(str(item))
            except (PermissionError,OSError) as err:
                errors.append(f"Could not read folder '{path}' ('{err}')")
        else:
            errors.append(f"{path} has encountered an error")
    return targets, errors

def appendJSON(outputPath:Path, report: dict[str,object]) -> None:
    outputPath.parent.mkdir(parents=True,exist_ok=True)
    line = json.dumps(report, separators=(",", ":"))
    with outputPath.open("a", encoding="utf-8", newline="\n") as outFile:
        outFile.write(line + "\n")

def printSummary(report: dict[str,object]) -> None:
    warningFlags = report["warningFlags"]
    fileInfo = report["file"]
    metaData = report["metadata"]
    sections = report["sections"]
    imports = report["imports"]
    exports = report["exports"]    
    strings = report["strings"]
    print(f"{fileInfo['name']} \n{fileInfo['path']}\n{fileInfo['sha256']}")
    for key, value in metaData.items():
        print(f"{key}: {value}")
    print("\nSections")
    for section in sections:
        flag = " [W+X]" if section["isWX"] else ""
        print(
            f"  {section['name']:<10} VA={section['virtualAddress']}"
            f"  Vsize = {section['virtualSize']:>8} RSize = {section['rawSize']:>8}"
            f"  Perms = {section['permissions']} Entropy = {section['entropy']:>4.2f} {flag}"
            )
    print(f"\nImports {len(imports)} dlls")
    if not imports:
        print(" None")
    for dll in imports:
        print(f" ({dll['dllName']}) ({dll['functionLength']}) functions")
        for fn in dll["functions"][:10]:
            print(f"    -{fn['name']} ({fn['address']})")
        if dll["functionLength"] > 10:
            print(f"    Excluded {dll['functionLength'] -10} more")
    print(f"\nExports ({len(exports)} symbols)")
    if not exports:
        print(" None")
    for exp in exports[:10]:
        fwd = f"    --> {exp['forwarder']}" if exp["forwarder"] else ""
        print(f"    #{exp['ordinal']:<4} {exp['name']} ({exp['rva']}) {fwd}")
    if len(exports) > 10:
        print(f"     Excluded {len(exports) - 10 } more")
    print(f"Warning Flag: {', '.join(warningFlags) if warningFlags else 'none'}")
    if strings is None:
        print("\nStrings: (Skipped)")
    else:
        asciiCap = " (capped)" if strings["asciiTruncated"] else ""
        print(f"\nASCII Strings ({strings['asciiCount']}) unique{asciiCap}")
        for text in strings["ascii"][:10]:
            print(f"    {text}")
        if strings['asciiCount'] > 10:
            print(f"    Excluded {strings['asciiCount'] -10} more")
        utf16Cap = " (capped)" if strings["utf16Truncated"] else ""
        print(f"\nUTF-16 Strings ({strings['utf16Count']}) unique{utf16Cap}")
        for text in strings["utf16"][:10]:
            print(f"    {text}")
        if strings["utf16Count"] >10:
            print(f"    Excluded {strings['utf16Count'] -10} more")

def getBinaryType(pe: pefile.PE) -> str:
    if pe.is_driver():
        return "driver"
    if pe.is_dll():
        return "dll"
    if pe.is_exe():
        return "exe"
    return "Unknown"

def getStrings(path: Path, minLength: int = 4, maxStrings: int = 0) -> dict[str,object]:
    rawBytes = path.read_bytes()
    asciiPattern = re.compile(rb"[\x20-\x7e]{" + str(minLength).encode("ascii")+rb",}")
    utf16Pattern = re.compile(rb"(?:[\x20-\x7e]\x00){"+ str(minLength).encode("ascii")+rb",}")
    asciiStrings: list[str] = []
    seenStrings: set[str] = set()
    asciiTruncated = False
    for match in asciiPattern.finditer(rawBytes):
        text = match.group().decode("ascii")
        if text not in seenStrings:
            if maxStrings > 0 and len(asciiStrings) >= maxStrings:
                asciiTruncated = True
                break
            seenStrings.add(text)
            asciiStrings.append(text)
    utf16Strings: list[str] = []
    utf16Seen: set[str] = set()
    utf16Truncated = False
    for match in utf16Pattern.finditer(rawBytes):
        text = match.group().decode("utf-16le")
        if text not in utf16Seen:
            if maxStrings > 0 and len(utf16Strings) >= maxStrings:
                utf16Truncated = True
                break
            utf16Seen.add(text)
            utf16Strings.append(text)
    return {
        "minLength": minLength,
        "maxStringsPerType": maxStrings,
        "asciiCount": len(asciiStrings),
        "utf16Count": len(utf16Strings),
        "asciiTruncated": asciiTruncated,
        "utf16Truncated": utf16Truncated,
        "ascii": asciiStrings,
        "utf16": utf16Strings,
    }

def getFlags(metaData: dict[str,object], sections: list[dict[str,object]], imports:list[dict[str,object]], exports: list[dict[str,object]]) -> list[str]:
    flags: list[str] = []
    if metaData["timeData"] == "None (0)":
        flags.append("Zero_timestamp")
    if metaData["overlaySize"] > 0:
        flags.append("hasOverlay")
    if not imports:
        flags.append("No_imports")
    for section in sections:
        name = section["name"]
        if section["isWX"]:
            flags.append(f"wx_section:{name}")
        if section["entropy"] >= 7:
            flags.append(f"high_entropy:{name}")
        vSize = section["virtualSize"]
        rSize = section["rawSize"]
        if (rSize == 0 and vSize > 0) or (rSize > 0 and vSize >rSize *2 and vSize > 8192):
            flags.append(f"virtual_size_expansion:{name}")
    return flags

def getMetadata(pe: pefile.PE, fileSize: int) -> dict[str,object]:
    machineCode = pe.FILE_HEADER.Machine
    machineName = pefile.MACHINE_TYPE.get(machineCode, f"Unknown (0x{machineCode:04X})")
    Magic = pe.OPTIONAL_HEADER.Magic
    peFromat = PEFormats.get(Magic, f"Unknown (0x{Magic:04X})")
    entryPoint = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    imageBase = pe.OPTIONAL_HEADER.ImageBase

    rawTimeData = pe.FILE_HEADER.TimeDateStamp
    if rawTimeData == 0:
        timeData = "None (0)"
    else:
        try:
            timeData = datetime.fromtimestamp(rawTimeData, tz=timezone.utc).isoformat()
        except(OverflowError, OSError, ValueError):
            timeData = f"Error: ({rawTimeData})"
    
    importHash = pe.get_imphash() or None

    overlayOffset = pe.get_overlay_data_start_offset()
    overlaySize = (fileSize - overlayOffset) if  overlayOffset is not None else 0

    return {
      "binaryType": getBinaryType(pe),
      "machine": machineName,
      "peFormat": peFromat,
      "importHash": importHash,
      "sectionCount": len(pe.sections),
      "overlayOffset": overlayOffset,
      "overlaySize": overlaySize,
      "timeData": timeData,
      "imageBase": f"0x{imageBase:X}",
      "entryPointRVA": f"0x{entryPoint:08X}"
    }

def getSections(pe: pefile.PE) -> list[dict[str,object]]:
    sections: list[dict[str,object]] = []
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("ascii", errors="replace") or "No Name"
        virtualAdd = section.VirtualAddress
        virtualSize = section.Misc_VirtualSize
        rawSize = section.SizeOfRawData
        permissions = decodePermissions(section.Characteristics)
        isWX = ("W" in permissions) and ("X" in permissions)
        entropy = round(section.get_entropy(),2)
        sectionHash = section.get_hash_sha256()
        sections.append(
            {
                "name": name,
                "virtualAddress": f"0x{virtualAdd:08X}",
                "virtualSize": virtualSize,
                "rawSize": rawSize,
                "permissions": permissions,
                "isWX": isWX,
                "entropy": entropy,
                "sha256": sectionHash,
            }
        )
    return sections

def getImports(pe: pefile.PE) -> list[dict[str,object]]:
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return []
    imports: list[dict[str,object]] = []
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dllName = entry.dll.decode("ascii", errors="replace") if entry.dll else "UNKNOWN"
        functions: list[dict[str,object]] = []
        for function in entry.imports:
            if function.name:
                functionName = function.name.decode("ascii", errors="replace")
            else:
                functionName = f"Ordinal #{function.ordinal:08X}"
            iAddress = f"0x{function.address:X}" if function.address is not None else None
            functions.append(
                {
                    "name": functionName,
                    "address": iAddress,
                }
            )
        imports.append(
                {
                    "dllName": dllName,
                    "functionLength": len(functions),
                    "functions": functions,
                }
        )
    return imports

def getExports(pe: pefile.PE) -> list[dict[str,object]]:
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        return []
    exports: list[dict[str,object]] = []
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if exp.name:
            expName = exp.name.decode("ascii", errors="replace") 
        else:
            expName = f"Ordinal #{exp.ordinal:08X} "
        forwarder = exp.forwarder.decode("ascii", errors="replace") if exp.forwarder else None
        rva = f"0x{exp.address:08x}" if exp.address is not None else None
        exports.append(
            {
                "ordinal": exp.ordinal,
                "name": expName,
                "rva": rva,
                "forwarder": forwarder
            }
    )
    return exports

def decodePermissions(permission: int) -> str:
    r = "R" if permission & memRead else "-"
    w = "W" if permission & memWrite else "-"
    x = "X" if permission & memExecute else "-"
    return f"{r} {w} {x}"

if __name__ == "__main__":
    main()
