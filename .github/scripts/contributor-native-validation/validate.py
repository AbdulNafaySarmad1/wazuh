"""Build Wazuh's registered inventory tests and retain their evidence."""

import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path.cwd()
SOURCE = ROOT / "source"
BUILD = SOURCE / "src/build"
EVIDENCE = ROOT / "evidence"
BUNDLE = ROOT / "windows-bundle"
PR_HEAD = "72fb529a709965434b854e8ed84d81264d91702c"
PR_BASE = "51812fa51582efb35ffc6c5713f296ba004e75c0"

# CTest display names differ from their CMake targets for the browser suite.
BROWSER_TEST = ("BrowsersExtensionsTests", "extended_sources_browser_extensions_unit_test")
PROVIDER_TESTS = {
    "Darwin": [BROWSER_TEST, ("sysInfoMacPackage_unit_test",) * 2, ("sysinfo_unit_test",) * 2],
    "Linux": [BROWSER_TEST, ("sysInfoPackagesLinuxHelper_unit_test",) * 2, ("sysInfoPackages_unit_test",) * 2],
    "Windows": [("sysInfoWindows_unit_test",) * 2],
}
COLLECTOR_IMPL = "syscollectorimp_unit_test"
COLLECTOR_FILTER = "--gtest_filter=SyscollectorBaselineTest.*:SyscollectorImpTest.defaultCtor:SyscollectorImpTest.noPackages"
COLLECTOR_TESTS = [
    (name, name) for name in (
        COLLECTOR_IMPL, "sys_normalizer_unit_test", "sqlite_unit_test", "dbsync_unit_test",
    )
]


def command(label, argv, *, cwd=ROOT, env=None, check=True, capture=False, timeout=None):
    argv = list(map(str, argv))
    status = None
    stdout = ""
    with (EVIDENCE / f"{label}.log").open("w", encoding="utf-8") as log:
        line = f"{cwd}> {shlex.join(argv)}"
        print(line, flush=True)
        print(line, file=log, flush=True)
        try:
            if capture:
                result = subprocess.run(
                    argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=log,
                    text=True, encoding="utf-8", errors="replace", timeout=timeout,
                )
                stdout = result.stdout
                status = result.returncode
            elif timeout:
                result = subprocess.run(argv, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
                status = result.returncode
            else:
                with subprocess.Popen(
                    argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace",
                ) as process:
                    for line in process.stdout:
                        print(line, end="", flush=True)
                        print(line, end="", file=log, flush=True)
                    status = process.wait()
        except (OSError, subprocess.TimeoutExpired) as error:
            print(error, file=log)
            print(error, file=sys.stderr)
            status = 124 if isinstance(error, subprocess.TimeoutExpired) else 127
        finally:
            print(f"Exit code: {status}", file=log)
            with (EVIDENCE / "commands.jsonl").open("a", encoding="utf-8") as results:
                print(json.dumps({"step": label, "cwd": str(cwd), "argv": argv, "exit_code": status}), file=results)
    if check and status:
        raise SystemExit(f"{label} failed with exit code {status}. See evidence/{label}.log.")
    return status, stdout


def info():
    architecture = {"x86_64": "X64", "amd64": "X64", "arm64": "ARM64", "aarch64": "ARM64"}
    machine = platform.machine()
    data = {
        "operating_system": platform.platform(),
        "machine": machine,
        "runner_arch": os.environ.get("RUNNER_ARCH"),
        "expected_arch": os.environ.get("EXPECTED_ARCH"),
        "image": os.environ.get("ImageOS"),
        "image_version": os.environ.get("ImageVersion"),
        "requested_sha": os.environ.get("EXPECTED_SHA"),
        "component": os.environ.get("COMPONENT"),
        "python": platform.python_version(),
    }
    (EVIDENCE / "runner.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(data, indent=2))
    if architecture.get(machine.lower()) != data["expected_arch"] or data["runner_arch"] != data["expected_arch"]:
        raise SystemExit("Runner architecture differs from the requested native architecture.")
    if platform.system() == "Darwin":
        command("macos-version", ["sw_vers"])
        command("xcode", ["xcodebuild", "-version"])
        command("macos-sdk", ["xcrun", "--show-sdk-version"])
    elif platform.system() == "Linux":
        command("linux-version", ["cat", "/etc/os-release"])
    elif platform.system() == "Windows":
        command("windows-version", [
            "pwsh", "-NoProfile", "-Command",
            "Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture | Format-List",
        ])


def verify_source():
    _, stdout = command("source-revision", ["git", "rev-parse", "HEAD"], cwd=SOURCE, capture=True)
    sha = stdout.strip()
    (EVIDENCE / "tested-sha.txt").write_text(sha + "\n", encoding="utf-8")
    if sha != os.environ["EXPECTED_SHA"]:
        raise SystemExit(f"Checked out {sha}; expected {os.environ['EXPECTED_SHA']}.")
    shutil.copy2(SOURCE / "src/deps.lock.mk", EVIDENCE)
    shutil.copy2(SOURCE / "VERSION.json", EVIDENCE / "VERSION.json")
    _, submodule = command(
        "http-request-revision", ["git", "ls-tree", "HEAD", "src/shared_modules/http-request"],
        cwd=SOURCE, capture=True,
    )
    (EVIDENCE / "http-request-gitlink.txt").write_text(submodule, encoding="utf-8")


def replay_tests(system, component):
    if os.environ.get("REPLAY") != "true":
        return
    if os.environ["EXPECTED_SHA"] != PR_BASE:
        raise SystemExit("Test replay is only supported on the PR 41946 historical base.")
    files = []
    if component in ("inventory", "data-provider") and system == "Darwin":
        files += [
            "src/data_provider/src/extended_sources/browser_extensions/tests/test_chrome_darwin.cpp",
            "src/data_provider/tests/sysInfoPackagesMAC/brewWrapper_test.cpp",
        ]
    if component in ("inventory", "data-provider") and system == "Linux":
        files.append("src/data_provider/src/extended_sources/browser_extensions/tests/test_chrome_linux.cpp")
    collector_fixture = "src/wazuh_modules/syscollector/tests/sysCollectorImp/syscollector_baseline_tests.cpp"
    if component in ("inventory", "syscollector"):
        files.append(collector_fixture)
    for path in files:
        command(
            f"replay-{Path(path).stem}",
            ["curl", "-fsSL", "--retry", "3", "-o", SOURCE / path,
             f"https://raw.githubusercontent.com/AbdulNafaySarmad1/wazuh/{PR_HEAD}/{path}"],
        )
    if collector_fixture in files:
        fixture = SOURCE / collector_fixture
        text = fixture.read_text(encoding="utf-8")
        marker = "TEST_F(SyscollectorBaselineTest, InventoryMetadataIsUpdatedOnce)"
        before, _, after = text.partition(marker)
        test, end, remaining = after.partition("\n}\n")
        # The baseline already friends the fixture class, but lacks the new FRIEND_TEST.
        scan = "Syscollector::instance().scan();"
        insertion = "        /// @brief The stateless reports"
        if not end or test.count(scan) != 3 or insertion not in before:
            raise SystemExit("Could not adapt the historical Syscollector test fixture.")
        helper = f"        static void scanInventory() {{ {scan} }}\n\n"
        before = before.replace(insertion, helper + insertion, 1)
        fixture.write_text(before + marker + test.replace(scan, "scanInventory();") + end + remaining, encoding="utf-8")
    note = "The Syscollector replay calls scan through the baseline's existing friend fixture.\n" if collector_fixture in files else ""
    (EVIDENCE / "replay.txt").write_text(
        "Test sources copied from " + PR_HEAD + "\n" + "\n".join(files) + "\n" + note, encoding="utf-8",
    )


def build(system):
    verify_source()
    component = os.environ["COMPONENT"]
    cross = system == "Windows"
    compiler = "i686-w64-mingw32-g++-posix" if cross else "c++"
    if cross:
        command("apt-update", ["sudo", "apt-get", "update"])
        command("apt-mingw", ["sudo", "apt-get", "install", "-y", "gcc-mingw-w64", "g++-mingw-w64", "make"])
        command("mingw-packages", ["dpkg-query", "-W", "gcc-mingw-w64-i686-posix", "g++-mingw-w64-i686-posix", "binutils-mingw-w64-i686"])
    command("compiler", [compiler, "--version"])
    command("compiler-target", [compiler, "-dumpmachine"])
    command("cmake", ["cmake", "--version"])
    command("ctest-version", ["ctest", "--version"])
    command("make", ["make", "--version"])
    replay_tests(system, component)

    target = "TARGET=winagent" if cross else "TARGET=agent"
    jobs = "2" if system == "Darwin" else "3"
    # Both revisions must use the source VERSION fallback, independent of the CI branch name.
    dep_env = os.environ.copy()
    dep_env.pop("GITHUB_REF", None)
    dep_env.pop("GITHUB_HEAD_REF", None)
    command("dependencies", ["make", "-C", "src", "deps", target, f"-j{jobs}"], cwd=SOURCE, env=dep_env)
    with (EVIDENCE / "indexer-template-sha256.txt").open("w", encoding="utf-8") as output:
        for path in sorted((SOURCE / "src/external/indexer-plugins").glob("*.json")):
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            print(f"{digest}  {path.name}", file=output)
    command("external-build", ["make", "-C", "src", "build-external", target, "TEST=1", f"-j{jobs}"], cwd=SOURCE)
    shutil.copy2(BUILD / "CMakeCache.txt", EVIDENCE / "CMakeCache.txt")

    tests = []
    targets = []
    if component in ("inventory", "data-provider"):
        tests += PROVIDER_TESTS[system]
        targets += ["sysinfo"]
        if cross:
            targets += ["sysinfo_test_tool"]
    if component in ("inventory", "syscollector"):
        tests += COLLECTOR_TESTS
        targets += ["syscollector"]
    targets += [target for _, target in tests]
    if targets:
        command("component-build", ["cmake", "--build", BUILD, "--parallel", jobs, "--target", *targets])
    if component in ("inventory", "timestamps"):
        time_suite = BUILD / "bin" / ("inventory_timestamps.exe" if cross else "inventory_timestamps")
        time_suite.parent.mkdir(parents=True, exist_ok=True)
        src = SOURCE / "src"
        gtest = src / "external/googletest"
        utils = src / "shared_modules/utils"
        flags = ["-DWIN32=1", "-static-libgcc", "-static-libstdc++"] if cross else []
        if "unixTimestampToISO8601(" in (utils / "timeHelper.h").read_text(encoding="utf-8"):
            flags.append("-DINVENTORY_HAS_EPOCH_FORMATTER")
        command("timestamp-build", [
            compiler, "-std=c++17", "-pthread", *flags, "-I", utils, "-I", gtest / "googletest/include",
            utils / "tests/timeHelper_test.cpp", Path(__file__).resolve().with_name("epoch_test.cpp"),
            "-L", gtest / "lib", "-lgtest_main", "-lgtest", "-o", time_suite,
        ])
    else:
        time_suite = None
    return [name for name, _ in tests], time_suite


def registered_tests(names):
    if not names:
        return [], None
    pattern = "^(" + "|".join(map(re.escape, names)) + ")$"
    _, stdout = command("ctest-discovery", ["ctest", "--test-dir", BUILD, "--show-only=json-v1", "-R", pattern], capture=True)
    (EVIDENCE / "ctest-discovery.json").write_text(stdout, encoding="utf-8")
    tests = json.loads(stdout)["tests"]
    if {test["name"] for test in tests} != set(names):
        raise SystemExit("A selected test is missing from the upstream CTest registration.")
    return tests, pattern


def test_directory(test):
    return Path(next(prop["value"] for prop in test["properties"] if prop["name"] == "WORKING_DIRECTORY"))


def gtest(label, binary, cwd, env=None):
    report = EVIDENCE / f"{label}.xml"
    options = [COLLECTOR_FILTER] if label == COLLECTOR_IMPL else []
    status, _ = command(
        label, [binary, *options, f"--gtest_output=xml:{report}"],
        cwd=cwd, env=env, check=False, timeout=300,
    )
    if not report.is_file() or int(ET.parse(report).getroot().get("tests", "0")) == 0:
        print(f"{label} produced no GoogleTest cases.")
        return status or 1
    return status


def unix():
    system = platform.system()
    names, time_suite = build(system)
    tests, pattern = registered_tests(names)
    results = []
    missing_case_report = False
    if pattern:
        command("native-binary-architecture", ["file", *(test["command"][0] for test in tests)])
        env = os.environ.copy()
        case_reports = EVIDENCE / "ctest-cases"
        case_reports.mkdir(exist_ok=True)
        env["GTEST_OUTPUT"] = f"xml:{case_reports}{os.sep}"
        if system == "Darwin":
            env["DYLD_LIBRARY_PATH"] = os.pathsep.join(map(str, (BUILD / "lib", BUILD / "bin")))
        else:
            env["LD_LIBRARY_PATH"] = os.pathsep.join(map(str, (BUILD / "lib", BUILD / "bin")))
        status, _ = command(
            "ctest", ["ctest", "--test-dir", BUILD, "-R", pattern, "-E", f"^{COLLECTOR_IMPL}$",
                      "--no-tests=error", "--timeout", "180",
                      "--output-on-failure", "--output-junit", EVIDENCE / "ctest.xml"],
            env=env, check=False,
        )
        results.append(status)
        for test in tests:
            binary = Path(test["command"][0])
            if test["name"] == COLLECTOR_IMPL:
                results.append(gtest(COLLECTOR_IMPL, binary, test_directory(test), env))
            elif not (case_reports / f"{binary.name}.xml").is_file():
                print(f"Missing GoogleTest report for {test['name']}.")
                missing_case_report = True
    if time_suite:
        command("timestamp-binary-architecture", ["file", time_suite])
        results.append(gtest("timestamps", time_suite, BUILD))
    return next((status for status in results if status), int(missing_case_report))


def cross():
    names, time_suite = build("Windows")
    tests, _ = registered_tests(names)
    manifest = {"sha": os.environ["EXPECTED_SHA"], "component": os.environ["COMPONENT"], "tests": []}
    for test in tests:
        # CTest omits the command when the registered Wine emulator is absent.
        name = test["name"]
        binaries = list(BUILD.rglob(f"{name}.exe"))
        if len(binaries) != 1:
            raise SystemExit(f"Expected one cross-built {name}.exe, found {len(binaries)}.")
        work = test_directory(test).relative_to(BUILD)
        manifest["tests"].append([name, binaries[0].relative_to(BUILD).as_posix(), work.as_posix()])
    if time_suite:
        manifest["tests"].append(["timestamps", time_suite.relative_to(BUILD).as_posix(), "."])
    binaries = [BUILD / entry[1] for entry in manifest["tests"]]
    if os.environ["COMPONENT"] in ("inventory", "data-provider"):
        binaries.append(BUILD / "bin/sysinfo_test_tool.exe")
    binaries.extend(path for folder in ("bin", "lib") for path in (BUILD / folder).glob("*.dll"))
    for path in binaries:
        dest = BUNDLE / path.relative_to(BUILD)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)
    (BUNDLE / "bin").mkdir(parents=True, exist_ok=True)
    for library in ("libstdc++-6.dll", "libgcc_s_dw2-1.dll", "libwinpthread-1.dll"):
        _, path = command(
            f"mingw-{library}", ["i686-w64-mingw32-g++-posix", f"-print-file-name={library}"], capture=True,
        )
        shutil.copy2(path.strip(), BUNDLE / "bin" / library)
    command("windows-binary-architecture", ["file", *binaries])
    (BUNDLE / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def registry_probe(env):
    import winreg

    name = "Wazuh Native Inventory CI " + uuid.uuid4().hex
    path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" + "\\" + name
    view = winreg.KEY_WOW64_64KEY
    created = False
    cleanup = "not created"
    observed = None
    error = None
    try:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | view) as key:
            created = True
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, name)
            winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, "1.0")
        status, stdout = command(
            "registry-provider", [BUNDLE / "bin/sysinfo_test_tool.exe", "--packages"],
            env=env, check=False, capture=True, timeout=180,
        )
        if status:
            raise RuntimeError(f"sysinfo_test_tool exited with {status}")
        matches = [item for item in json.loads(stdout)["packages"] if item.get("name") == name]
        if len(matches) != 1 or matches[0].get("type") != "win":
            raise RuntimeError("The live Windows uninstall provider did not return the seeded record")
        observed = matches[0].get("size")
        if type(observed) is not int or observed != -1:
            raise RuntimeError(f"Expected raw provider size -1, observed {observed!r}")
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError) as failure:
        error = str(failure)
    finally:
        if created:
            cleanup = "failed"
            try:
                winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, path, view)
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | view):
                        raise RuntimeError("Registry fixture still exists after deletion")
                except FileNotFoundError:
                    cleanup = "verified absent"
            except (OSError, RuntimeError) as failure:
                error = f"{error or ''} Registry fixture cleanup failed: {failure}"
    print(f"Live uninstall-registry provider size: {observed!r}. Fixture cleanup: {cleanup}. {error or ''}".rstrip())
    suite = ET.Element("testsuite", name="live_registry_provider", tests="1", failures=str(int(error is not None)))
    case = ET.SubElement(suite, "testcase", name="UnmeasuredUninstallPackage", classname="live_registry_provider")
    if error:
        ET.SubElement(case, "failure", message=error)
    ET.SubElement(case, "system-out").text = f"Raw provider size: {observed!r}\nFixture cleanup: {cleanup}"
    ET.ElementTree(suite).write(EVIDENCE / "registry-provider.xml", encoding="utf-8", xml_declaration=True)
    return int(error is not None)


def windows():
    manifest = json.loads((BUNDLE / "manifest.json").read_text(encoding="utf-8"))
    if manifest["sha"] != os.environ["EXPECTED_SHA"] or manifest["component"] != os.environ["COMPONENT"]:
        raise SystemExit("Downloaded binaries do not match the requested revision and component.")
    shutil.copy2(BUNDLE / "manifest.json", EVIDENCE)
    (EVIDENCE / "tested-sha.txt").write_text(manifest["sha"] + "\n", encoding="utf-8")
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join((str(BUNDLE / "bin"), str(BUNDLE / "lib"), env["PATH"]))
    results = []
    for name, exe, work in manifest["tests"]:
        cwd = BUNDLE / work
        cwd.mkdir(parents=True, exist_ok=True)
        results.append(gtest(name, BUNDLE / exe, cwd, env))
    if manifest["component"] in ("inventory", "data-provider"):
        results.append(registry_probe(env))
    if not results:
        raise SystemExit("The Windows bundle contained no selected tests.")
    return int(any(results))


def summary():
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
        def line(message):
            print(message, file=output)

        line("## Contributor native validation")
        for filename in ("runner.json", "tested-sha.txt", "replay.txt"):
            path = EVIDENCE / filename
            if path.is_file():
                line(f"\n**{filename}**\n\n```\n{path.read_text(encoding='utf-8').rstrip()}\n```")
        line(f"\nValidation step outcome **{os.environ.get('VALIDATION_OUTCOME') or 'unavailable'}**")
        results = EVIDENCE / "commands.jsonl"
        if results.is_file():
            line("\n| Command | Exit code |\n|---|---:|")
            for raw in results.read_text(encoding="utf-8").splitlines():
                entry = json.loads(raw)
                line(f"| `{entry['step']}` | {entry['exit_code']} |")
        line("\n| Report | Cases | Failures | Errors | Skipped |\n|---|---:|---:|---:|---:|")
        for report in sorted(EVIDENCE.rglob("*.xml")):
            report_name = report.relative_to(EVIDENCE).as_posix()
            try:
                suite = ET.parse(report).getroot()
            except ET.ParseError:
                line(f"| {report_name} | Invalid or incomplete XML | | | |")
                continue
            counts = [suite.get(key, "0") for key in ("tests", "failures", "errors")]
            counts.append(suite.get("skipped", str(len(suite.findall(".//testcase/skipped")))))
            line(f"| {report_name} | {' | '.join(counts)} |")
        line("\nCTest counts suites. GoogleTest XML counts cases, including the cases in ctest-cases/. Registry XML covers the real provider on Windows.")
        line("Windows binaries are built on Linux. Syscollector fixtures mock the provider and transport while using local SQLite.")
        line("A replay can fail on the historical base. Refer to the logs for the exact assertion and exit code.")


if __name__ == "__main__":
    EVIDENCE.mkdir(exist_ok=True)
    actions = {"info": info, "unix": unix, "cross": cross, "windows": windows, "summary": summary}
    sys.exit(actions[sys.argv[1]]())
