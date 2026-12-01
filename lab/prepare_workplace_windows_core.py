#!/usr/bin/env python3
"""Build an unattended Server Core fixture from the supplied evaluation media."""

import argparse
import json
import os
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path
from xml.sax.saxutils import escape

from region import ROOT, eventually
from windows_web_browser import Console


def write_private(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as destination:
        destination.write(data)


def answer(password):
    password = escape(password)
    command = ("powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "
               "\"$drive = (Get-Volume -FileSystemLabel OCEAN_PROBE).DriveLetter; "
               "& (Join-Path ($drive + ':\\') 'prepare_workplace_windows_core.ps1')\"")
    return f'''<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>260</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>
        </Disk>
        <WillShowUI>OnError</WillShowUI>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>1</Value></MetaData></InstallFrom>
          <InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo><WillShowUI>OnError</WillShowUI>
        </OSImage>
      </ImageInstall>
      <UserData><AcceptEula>true</AcceptEula><FullName>Ocean Lab</FullName><Organization>Ocean Lab</Organization></UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>WORKPLACECORE</ComputerName><TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE><HideEULAPage>true</HideEULAPage><ProtectYourPC>3</ProtectYourPC></OOBE>
      <UserAccounts><AdministratorPassword><Value>{password}</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts>
      <AutoLogon><Username>Administrator</Username><Enabled>true</Enabled><LogonCount>1</LogonCount><Password><Value>{password}</Value><PlainText>true</PlainText></Password></AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add"><Order>1</Order><Description>Record the Server Core fixture</Description><CommandLine>{escape(command)}</CommandLine></SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
'''


def prepare(state, iso):
    inputs = state / "server-core-install"
    inputs.mkdir(mode=0o700)
    installation = inputs / "Autounattend.xml"
    write_private(installation, answer("Oc9-" + secrets.token_urlsafe(24)))
    write_private(inputs / "fixture.secret", json.dumps({"password": "Oc9-" + secrets.token_urlsafe(24)}))
    script = ROOT / "lab/start_windows_domain_fixture.py"
    command = [sys.executable, "-B", script, "--state", state, "--iso", iso, "--profile", "server-core",
               "--answer-file", installation, "--guest-file", ROOT / "lab/prepare_workplace_windows_core.ps1",
               "--guest-file", inputs / "fixture.secret"]
    guest = state / "server-core"
    with (inputs / "installer.log").open("wb") as log, subprocess.Popen(
            command, stdout=log, stderr=log, start_new_session=True) as installer:
        def monitor():
            if installer.poll() is not None:
                raise RuntimeError("the Server Core launcher stopped before opening QMP")
            try:
                return Console(guest / "qmp")
            except OSError as error:
                raise RuntimeError("the installation monitor has not opened") from error

        try:
            console = eventually(monitor, 60)
            try:
                for _ in range(18):
                    console.press("spc")
                    time.sleep(0.55)
            finally:
                console.close()

            def installed():
                if installer.poll() is not None:
                    raise RuntimeError("the Server Core installer stopped before the native checkpoint")
                serial = (guest / "guest-serial.log").read_text(errors="replace")
                if "OCEAN-WORKPLACE-CORE-BASE " not in serial:
                    raise RuntimeError("the Windows installer did not produce the Server Core checkpoint")

            eventually(installed, 1800)
            console = Console(guest / "qmp")
            try:
                console.command("system_powerdown")
            finally:
                console.close()
            if installer.wait(85):
                raise RuntimeError("the Server Core source guest did not shut down cleanly")
        finally:
            if installer.poll() is None:
                os.killpg(installer.pid, signal.SIGTERM)
                installer.wait(30)
    print("The native Server Core evaluation fixture is installed and powered off.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--iso", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.state.resolve(strict=True), args.iso.resolve(strict=True))


if __name__ == "__main__":
    main()
