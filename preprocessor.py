import binascii
import gzip
import os
import platform
import random
import re
import shutil
import string
import struct
import subprocess
import sys
import sysconfig
import tempfile
import time
from pathlib import Path
import importlib.util
import json

SCAT_EXTENSIONS = [".hdf", ".qmdl", ".qmdl2", ".dlf", ".sdm", ".sdmraw"]
# efira is used only for the formats not supported by scat
EFIRA_EXTENSIONS = [".mlog", ".muxz", ".muxraw", ".qdss", ".trp", ".log", ".log.gz"]

EFIRA_IMAGE = "ghcr.io/reyzzxx/efira-viewer"

EFIRA_DISSECTORS = {
    ("LTE", "UL-DCCH"): "lte-rrc.ul.dcch",
    ("LTE", "DL-DCCH"): "lte-rrc.dl.dcch",
    ("NR", "UL-DCCH"): "nr-rrc.ul.dcch",
    ("NR", "DL-DCCH"): "nr-rrc.dl.dcch",
}


def check_dep_installed(name: str) -> bool:
    spec = importlib.util.find_spec(name)
    return spec is not None


def print_stderr(message: str):
    print(f"error: {message}", file=sys.stderr)


def check_python_version(required_version: tuple[int, int]):
    if sys.version_info < required_version:
        print_stderr(
            f"python {required_version[0]}.{required_version[1]} or newer is required"
        )
        sys.exit(1)


def bool_question(question: str) -> bool:
    answer = input(question).lower()
    while True:
        if answer == "y":
            return True
        elif answer == "n":
            return False
        else:
            answer = input("please enter Y or N ")


def is_externally_managed() -> bool:
    if sys.prefix != sys.base_prefix:
        # we're in a venv
        return False
    else:
        syspath = sysconfig.get_path("stdlib", sysconfig.get_default_scheme())
        external_path = os.path.join(syspath, "EXTERNALLY-MANAGED")
        if os.path.exists(external_path):
            return True
    return False


def install_dependency(name: str, package_url: str):
    print(f"trying to install {name}...")
    if is_externally_managed():
        print_stderr(
            f"this environment is externally managed, install {name} manually or run this script in a venv"
        )
        sys.exit(1)
    try:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", package_url, "-q", "-q"]
        )
    except subprocess.CalledProcessError:
        print_stderr(f"can't install {name}. please install it manually")
        sys.exit(1)
    if shutil.which(name):
        print(f"{name} successfully installed")


def get_tshark_path() -> str:
    if shutil.which("tshark"):
        return "tshark"

    tshark_path = None
    if platform.system() == "Windows":
        program_files = [
            os.getenv("ProgramFiles"),
            os.getenv("ProgramFiles(x86)"),
            os.getenv("ProgramW6432"),
        ]

        for path in program_files:
            if path:
                possible_path = os.path.join(path, "Wireshark", "tshark.exe")
                if os.path.exists(possible_path):
                    tshark_path = possible_path
                    break
    return tshark_path


def get_scat_version() -> tuple[int, ...] | None:
    try:
        result = subprocess.run(["scat", "--version"], capture_output=True, text=True)
    except OSError:
        return None
    match = re.search(r"SCAT (\d+)\.(\d+)", result.stdout)
    return tuple(map(int, match.groups())) if match else None


def check_scat_version(required_version: tuple[int, int]):
    version = get_scat_version()
    if version is None or version < required_version:
        print_stderr(
            f"scat {required_version[0]}.{required_version[1]} or newer is required. "
            "you can upgrade it by running 'pip install -U signalcat'"
        )
        sys.exit(1)


def is_docker_running() -> bool:
    result = subprocess.call(
        ["docker", "ps"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    return result == 0


def check_efira():
    if not shutil.which("docker"):
        print_stderr("docker not found, it's needed to run efira")
        print("install it and run this script again: https://docs.docker.com/get-started/get-docker/")
        sys.exit(1)

    if not is_docker_running():
        print("docker isn't running or you can't access it. please start it")
        print("waiting for docker... (press Ctrl+C to cancel)")
        while not is_docker_running():
            time.sleep(2)

    installed = subprocess.call(
        ["docker", "image", "inspect", EFIRA_IMAGE],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if installed != 0:
        if not bool_question(
            "efira isn't installed. should I download it (about 140 MB)? [Y/N] "
        ):
            sys.exit(1)
        subprocess.check_call(["docker", "pull", EFIRA_IMAGE])


def check_scat():
    if not shutil.which("scat"):
        res = bool_question(
            "scat isn't installed. should I try to install it automatically? [Y/N] "
        )
        if res:
            install_dependency("scat", "signalcat")
        else:
            print("please install it manually")
            sys.exit(1)
    check_scat_version((2, 0))


def check_prerequisites(file_extension: str):
    check_python_version((3, 10))
    if file_extension in EFIRA_EXTENSIONS:
        print(f"{file_extension[1:]} logs are converted with efira")
        check_efira()
    else:
        check_scat()

    if get_tshark_path() is None:
        print_stderr("tshark not found. please install wireshark/tshark")
        sys.exit(1)

    if not check_dep_installed("json_stream"):
        print(
            "Warning: json_stream isn't installed, it can speedup NSG log parsing. You can install it by running 'pip install json_stream'"
        )


def get_random_string(length: int):
    letters = string.ascii_lowercase
    return "".join(random.choice(letters) for _ in range(length))


def convert_log_to_pcap_with_scat(
    input_file: Path, output_file: Path, file_extension: str
):
    sdm = file_extension in [".sdm", ".sdmraw"]
    if sdm:
        arguments = ["-t", "sec"]
    else:
        arguments = ["-t", "qc", "-C", "--cacombos", "--disable-crc-check"]
    subprocess.check_call(
        ["scat", *arguments, "-d", input_file, "-F", output_file],
        stdout=subprocess.DEVNULL,
    )


def efira_command(mounts: list, main_class: str, *arguments: str) -> list:
    command = ["docker", "run", "--rm", "-i"]
    for mount in mounts:
        command += ["--mount", f"type=bind,{mount}"]
    # -Xss4m is what the viewer uses, deeply nested messages need it
    command += ["--entrypoint", "java", EFIRA_IMAGE, "-Xss4m"]
    command += ["-cp", "/app/efira-mlog.jar:/app/efira-raw.jar", main_class]
    return command + list(arguments)


def convert_log_to_mlog(input_file: Path, output_file: Path):
    mounts = [
        f"source={input_file},target=/in/{input_file.name},readonly",
        f"source={output_file.parent},target=/out",
    ]
    arguments = [f"/in/{input_file.name}", f"/out/{output_file.name}", "--tools", "/app"]
    subprocess.check_call(
        efira_command(mounts, "efira.raw.Open", *arguments), stdout=subprocess.DEVNULL
    )


def read_efira_answer(stream) -> dict:
    # an answer is "OK <length>" and that many bytes of gzipped json, or "ERR <reason>"
    status, value = stream.readline().decode().strip().split(" ", 1)
    if status != "OK":
        raise RuntimeError(f"efira can't read this log: {value}")
    return json.loads(gzip.decompress(stream.read(int(value))))


def read_efira_messages(mlog: Path) -> list:
    mounts = [f"source={mlog},target=/in/{mlog.name},readonly"]
    command = efira_command(mounts, "efira.mlog.Worker", f"/in/{mlog.name}")
    messages = []
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as reader:
        log = read_efira_answer(reader.stdout)
        for number, row in enumerate(log["m"]):
            time_ms, layer, channel = row[0], log["layers"][row[2]], row[4]
            dissector = EFIRA_DISSECTORS.get((layer, channel))
            if dissector:
                reader.stdin.write(f"m {number}\n".encode())
                reader.stdin.flush()
                pdu = read_efira_answer(reader.stdout)["hex"]
                messages.append((time_ms, dissector, bytes.fromhex(pdu)))
    return messages


def write_exported_pdu_pcap(output_file: Path, messages: list):
    with open(output_file, "wb") as pcap:
        # link type 252 is LINKTYPE_WIRESHARK_UPPER_PDU
        pcap.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 252))
        for time_ms, dissector, pdu in messages:
            # tag 12 is the dissector name, tag 0 ends the tags. The name isn't padded
            # because uecapabilityparser would read the padding as part of it
            tags = struct.pack(">HH", 12, len(dissector)) + dissector.encode("ascii")
            packet = tags + bytes(4) + pdu
            seconds, millis = divmod(time_ms, 1000)
            size = len(packet)
            pcap.write(struct.pack("<IIII", seconds, millis * 1000, size, size))
            pcap.write(packet)


def convert_log_to_pcap_with_efira(input_file: Path, output_file: Path):
    input_file = input_file.resolve()
    with tempfile.TemporaryDirectory() as temp:
        mlog = input_file
        if input_file.suffix.lower() != ".mlog":
            mlog = Path(temp).resolve() / "log.mlog"
            convert_log_to_mlog(input_file, mlog)
        write_exported_pdu_pcap(output_file, read_efira_messages(mlog))


def convert_nsg_json_to_pcap(input_file: Path, output_file: Path):
    data = None
    with open(input_file, "r") as f:
        if check_dep_installed("json_stream"):
            import json_stream

            data = json_stream.load(f)
        else:
            data = json.load(f)

        if data is None:
            print("error: failed to read json file")

        with open(output_file, "wb") as pcap:
            header = data.get("PCAPHeader")
            if not header:
                print(
                    "error: failed to read PCAPHeader from json file. Likely not a valid NSG json file"
                )
            pcap.write(binascii.unhexlify(header))

            for item in data.get("data", []):
                for message in item.get("messages", []):
                    packet = message.get("PCAPPacket")
                    if packet:
                        pcap.write(binascii.unhexlify(packet))


def optimize_pcap(input_file: Path, output_file: Path):
    tshark_path = get_tshark_path()
    filters = 'lte-rrc.RAT_Type or lte-rrc.rat_Type or nr-rrc.rat_Type or lte-rrc.ulDedicatedMessageSegment_r16_element or nr-rrc.ulDedicatedMessageSegment_r16_element or gsmtap_log.string matches ".*UE CA Combos.*"'
    lua_script = "lua_script:wireshark_plugin/scat.lua"
    subprocess.check_call(
        [
            tshark_path,
            "-X",
            lua_script,
            "-Y",
            filters,
            "-r",
            input_file,
            "-w",
            output_file,
            "-F",
            "pcap",
        ]
    )


def main():
    if len(sys.argv) >= 2:
        input_file = sys.argv[1]
    else:
        print_stderr("no argument supplied")
        print("usage: python preprocessor.py inputfile")
        sys.exit(1)

    input_file_stripped = input_file.strip("'\"")
    input_file_path = Path(input_file_stripped)

    if not input_file_path.exists():
        print(f"error: {input_file} doesn't exist")
        sys.exit(1)

    file_extension = input_file_path.suffix.lower()
    if input_file_path.name.lower().endswith(".log.gz"):
        file_extension = ".log.gz"

    supported_extensions = [
        ".pcap",
        ".pcapng",
        ".json",
        *SCAT_EXTENSIONS,
        *EFIRA_EXTENSIONS,
    ]

    if file_extension not in supported_extensions:
        print(f"error: extension {file_extension} not supported")
        print(
            f"this script supports only the following extensions: {str(supported_extensions)[1:-1]}"
        )
        sys.exit(1)

    check_prerequisites(file_extension)

    path_without_extension = input_file_stripped[: -len(file_extension)]
    rnd = "-" + get_random_string(4)

    # docker can't mount files from network shares (mapped drives resolve to UNC paths)
    if os.name == "nt" and str(input_file_path.resolve()).startswith("\\\\"):
        print("input is on a network share, copying it to a temp folder...")
        temp_dir = tempfile.TemporaryDirectory()  # removed on exit
        input_file_path = Path(shutil.copy(input_file_path, temp_dir.name))

    if file_extension in [".json", *SCAT_EXTENSIONS, *EFIRA_EXTENSIONS]:
        output_pcap = Path(f"{path_without_extension}{rnd}.pcap")
        print(f"converting {file_extension[1:]} to pcap...")
        if file_extension in [".json"]:
            convert_nsg_json_to_pcap(input_file_path, output_pcap)
        elif file_extension in EFIRA_EXTENSIONS:
            convert_log_to_pcap_with_efira(input_file_path, output_pcap)
        else:
            convert_log_to_pcap_with_scat(input_file_path, output_pcap, file_extension)
        print(f"pcap saved to {output_pcap}")
    else:
        output_pcap = input_file_path

    print("optimizing pcap by removing messages not used by uecapabilityparser...")
    output_pcap_optimized = Path(f"{path_without_extension}{rnd}-optimized.pcap")
    optimize_pcap(output_pcap, output_pcap_optimized)
    print(f"optimized pcap saved to {output_pcap_optimized}")


if __name__ == "__main__":
    main()
