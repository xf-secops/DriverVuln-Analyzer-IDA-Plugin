# -*- coding: utf-8 -*-
# driver_vuln_analyzer_ida.py
#
# IDA Plugin — Driver Vuln Analyzer: collect IOCTLs heuristically, decode CTL_CODE,
# highlight sensitive calls and device names, and generate a JSON report.
#
# Usage:
#  - As a plugin: Edit → Plugins → Driver Vuln Analyzer (or the hotkey below).
#  - As a script: Alt+F7 and run this file.
#
import json
import os
import time

import idaapi
import idautils
import idc

PLUGIN_NAME = "Driver Vuln Analyzer"
HOTKEY = "Ctrl-Alt-9"

METHODS = {
    0: "METHOD_BUFFERED",
    1: "METHOD_IN_DIRECT",
    2: "METHOD_OUT_DIRECT",
    3: "METHOD_NEITHER",
}
ACCESS = {
    0: "FILE_ANY_ACCESS (0)",
    1: "FILE_READ_ACCESS (0x1)",
    2: "FILE_WRITE_ACCESS (0x2)",
    3: "FILE_READ|WRITE (0x3)",
}
DEVICE_TYPES = {
    0x01: "FILE_DEVICE_BEEP", 0x02: "FILE_DEVICE_CD_ROM", 0x03: "FILE_DEVICE_CD_ROM_FILE_SYSTEM",
    0x04: "FILE_DEVICE_CONTROLLER", 0x05: "FILE_DEVICE_DATALINK", 0x06: "FILE_DEVICE_DFS",
    0x07: "FILE_DEVICE_DISK", 0x08: "FILE_DEVICE_DISK_FILE_SYSTEM", 0x09: "FILE_DEVICE_FILE_SYSTEM",
    0x0B: "FILE_DEVICE_KEYBOARD", 0x0F: "FILE_DEVICE_MOUSE", 0x11: "FILE_DEVICE_NAMED_PIPE",
    0x12: "FILE_DEVICE_NETWORK", 0x14: "FILE_DEVICE_NETWORK_FILE_SYSTEM", 0x15: "FILE_DEVICE_NULL",
    0x17: "FILE_DEVICE_PHYSICAL_NETCARD", 0x18: "FILE_DEVICE_PRINTER", 0x1B: "FILE_DEVICE_SERIAL_PORT",
    0x1D: "FILE_DEVICE_SOUND", 0x21: "FILE_DEVICE_TRANSPORT", 0x22: "FILE_DEVICE_UNKNOWN",
    0x23: "FILE_DEVICE_VIDEO", 0x24: "FILE_DEVICE_VIRTUAL_DISK", 0x29: "FILE_DEVICE_BATTERY",
    0x2D: "FILE_DEVICE_MASS_STORAGE", 0x2F: "FILE_DEVICE_KS", 0x31: "FILE_DEVICE_SMARTCARD",
    0x33: "FILE_DEVICE_DVD", 0x37: "FILE_DEVICE_SERENUM", 0x39: "FILE_DEVICE_KSEC",
}
SUSPICIOUS_APIS = {
    "MmMapIoSpace","MmUnmapIoSpace","MmGetSystemRoutineAddress","MmMapLockedPagesSpecifyCache",
    "MmGetPhysicalAddress","ZwMapViewOfSection","ZwCreateSection","ZwOpenProcess","ZwWriteVirtualMemory",
    "ObReferenceObjectByName","ObOpenObjectByPointer","IoCreateDevice","IoCreateSymbolicLink",
    "IoBuildDeviceIoControlRequest","ProbeForRead","ProbeForWrite","RtlCopyMemory","memcpy","memmove",
    "strcpy","sprintf","KeStackAttachProcess","KeAttachProcess","KeRaiseIrql","KeLowerIrql","PsCreateSystemThread",
    "READ_MSR","WRMSR","rdmsr","wrmsr","rdpmc"
}

def decode_ioctl(value):
    device = (value >> 16) & 0xFFFF
    access = (value >> 14) & 0x3
    function = (value >> 2) & 0xFFF
    method = value & 0x3
    return {
        "hex": "0x%08X" % value,
        "device_raw": device,
        "device": DEVICE_TYPES.get(device, "UNKNOWN_DEVICE(0x%X)" % device),
        "access_raw": access,
        "access": ACCESS.get(access, "UNKNOWN_ACCESS(%d)" % access),
        "function": int(function),
        "method_raw": method,
        "method": METHODS.get(method, "UNKNOWN_METHOD(%d)" % method),
    }

def likely_ioctl(dword):
    method = dword & 0x3
    access = (dword >> 14) & 0x3
    function = (dword >> 2) & 0xFFF
    device = (dword >> 16) & 0xFFFF
    if method not in METHODS or access not in ACCESS: return False
    if function == 0: return False
    if device not in DEVICE_TYPES and device != 0x22: return False  # allow common UNKNOWN
    return True

def collect_device_strings(minlen=5, limit=2000):
    devs = []
    try:
        s = idautils.Strings()
        s.setup(minlen)
        for st in s:
            if st is None: continue
            val = str(st)
            if val.startswith("\\Device\\") or val.startswith("\\DosDevices\\") or val.startswith("\\??\\"):
                devs.append(val)
                if len(devs) >= limit: break
    except Exception:
        pass
    return sorted(set(devs))

def function_name(ea):
    n = idc.get_func_name(ea)
    return n if n else "sub_%X" % ea

def scan_function_for_ioctls(func_ea):
    ioctls = {}
    calls = set()
    for ea in idautils.FuncItems(func_ea):
        mnem = idc.print_insn_mnem(ea).lower()
        # immediates
        for op in (0,1):
            if idc.get_operand_type(ea, op) == idc.o_imm:
                val = idc.get_operand_value(ea, op) & 0xFFFFFFFF
                if likely_ioctl(val):
                    ioctls.setdefault(val, []).append(ea)
        # calls → suspicious APIs
        if mnem == "call":
            callee = idc.get_operand_value(ea, 0)
            name = idc.get_name(callee, idaapi.GN_VISIBLE)
            if name:
                short = name.split("::")[-1]
                if short in SUSPICIOUS_APIS or name in SUSPICIOUS_APIS:
                    calls.add(short)
    return ioctls, sorted(calls)

def analyze_all():
    print("[*] %s — starting..." % PLUGIN_NAME)
    report = {
        "input": idaapi.get_root_filename(),
        "time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "device_strings": collect_device_strings(),
        "functions": [],
        "ioctls_flat": [],
        "summary": {"functions_with_ioctl": 0, "unique_ioctls": 0, "method_neither_present": False}
    }

    ioctl_global = {}
    funcs_with_ioctl = 0

    for f_ea in idautils.Functions():
        fn = idaapi.get_func(f_ea)
        if not fn: continue
        fn_name = function_name(f_ea)
        ioctls, calls = scan_function_for_ioctls(f_ea)
        if ioctls:
            funcs_with_ioctl += 1
        fn_entry = {
            "name": fn_name,
            "start_ea": "0x%X" % fn.start_ea,
            "end_ea": "0x%X" % fn.end_ea,
            "ioctls": [],
            "suspicious_calls": calls,
            "red_flags": []
        }
        meth_neither_in_fn = False
        for val, eas in ioctls.items():
            dec = decode_ioctl(val)
            if dec["method_raw"] == 3:
                meth_neither_in_fn = True
            fn_entry["ioctls"].append({
                "value": dec["hex"],
                "device": dec["device"],
                "function": dec["function"],
                "method": dec["method"],
                "access": dec["access"],
                "sites": ["0x%X" % ea for ea in eas],
            })
            # global aggregation
            G = ioctl_global.setdefault(val, {"count": 0, "where": set(), "dec": dec})
            G["count"] += len(eas)
            G["where"].add(fn_name)
        if meth_neither_in_fn:
            fn_entry["red_flags"].append("IOCTL METHOD_NEITHER detected (validate buffers/pointers carefully)")
        # heuristic: memory copy without ProbeForRead/Write
        if any(x in calls for x in ("RtlCopyMemory","memcpy","memmove","strcpy","sprintf")) and \
           not any(x in calls for x in ("ProbeForRead","ProbeForWrite")):
            fn_entry["red_flags"].append("Memory copy observed without ProbeForRead/Write")
        report["functions"].append(fn_entry)

    # flat IOCTLs
    for val, info in sorted(ioctl_global.items(), key=lambda kv: (-kv[1]["count"], kv[0])):
        report["ioctls_flat"].append({
            "value": info["dec"]["hex"],
            "device": info["dec"]["device"],
            "function": info["dec"]["function"],
            "method": info["dec"]["method"],
            "access": info["dec"]["access"],
            "frequency": info["count"],
            "functions": sorted(list(info["where"]))
        })

    report["summary"]["functions_with_ioctl"] = funcs_with_ioctl
    report["summary"]["unique_ioctls"] = len(ioctl_global)
    report["summary"]["method_neither_present"] = any(x["dec"]["method_raw"] == 3 for x in ioctl_global.values())

    # output
    outdir = idaapi.get_user_idadir() or os.getcwd()
    outpath = os.path.join(outdir, "driver_vuln_report_%s.json" % idaapi.get_root_filename())
    with open(outpath, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print("\n=== Driver Vuln Analyzer / summary ===")
    print("Input: %s" % report["input"])
    print("Functions with IOCTLs: %d | Unique IOCTLs: %d | METHOD_NEITHER?: %s" % (
        report["summary"]["functions_with_ioctl"],
        report["summary"]["unique_ioctls"],
        report["summary"]["method_neither_present"]))
    if report["device_strings"]:
        print("Devices: %s" % (", ".join(report["device_strings"][:6]) + (" ..." if len(report["device_strings"])>6 else "")))
    print("JSON report saved to: %s" % outpath)
    idaapi.info("Driver Vuln Analyzer finished.\nJSON: %s" % outpath)

class driver_vuln_plugin_t(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "Analyze IOCTLs and common Windows driver vulnerability hotspots"
    help = "Scans for IOCTL constants, suspicious APIs, device names"
    wanted_name = PLUGIN_NAME
    wanted_hotkey = ""

    def init(self):
        # register menu action
        self.action_name = "driver_vuln:run"
        desc = idaapi.action_desc_t(
            self.action_name, PLUGIN_NAME, idaapi.simple_action_handler_t(self.run), "Ctrl+Alt-9", PLUGIN_NAME, 0
        )
        idaapi.register_action(desc)
        idaapi.attach_action_to_menu("Edit/Plugins/", self.action_name, idaapi.SETMENU_APP)
        return idaapi.PLUGIN_OK

    def run(self, arg=0):
        analyze_all()

    def term(self):
        try:
            idaapi.detach_action_from_menu("Edit/Plugins/", self.action_name)
            idaapi.unregister_action(self.action_name)
        except Exception:
            pass

def PLUGIN_ENTRY():
    return driver_vuln_plugin_t()

# Allow running as a plain script
if __name__ == "__main__":
    analyze_all()
