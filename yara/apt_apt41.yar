/*
   Yara Rule Set
   Author: Florian Roth
   Date: 2019-08-07
   Identifier: APT41
   Reference: https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html
   License: https://creativecommons.org/licenses/by-nc/4.0/
*/

/* Rule Set ----------------------------------------------------------------- */

import "pe"

rule APT_APT41_POISONPLUG_3 {
   meta:
      description = "Detects APT41 malware POISONPLUG"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html"
      date = "2019-08-07"
      score = 80
      hash1 = "70c03ce5c80aca2d35a5555b0532eedede24d4cc6bdb32a2c8f7e630bba5f26e"
      id = "e150dd69-c611-53de-9c7d-de28d3a208dc"
   strings:
      $s1 = "Rundll32.exe \"%s\", DisPlay 64" fullword ascii
      $s2 = "tcpview.exe" fullword ascii
      $s3 = "nuR\\noisreVtnerruC\\swodniW\\tfosorciM\\erawtfoS" fullword ascii /* reversed goodware string 'Software\\Microsoft\\Windows\\CurrentVersion\\Run' */
      $s4 = "AxEeulaVteSgeR" fullword ascii /* reversed goodware string 'RegSetValueExA' */
      $s5 = "%04d-%02d-%02d_%02d-%02d-%02d.dmp" fullword ascii
   condition:
      uint16(0) == 0x5a4d and filesize < 900KB and 3 of them
}

rule APT_APT41_POISONPLUG_SHADOW {
   meta:
      description = "Detects APT41 malware POISONPLUG SHADOW"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html"
      date = "2019-08-07"
      score = 85
      hash1 = "462a02a8094e833fd456baf0a6d4e18bb7dab1a9f74d5f163a8334921a4ffde8"
      id = "498ee392-23e0-4cc4-9a4f-126aaabd6a64"
   condition:
      uint16(0) == 0x5a4d and filesize < 500KB and pe.imphash() == "c67de089f2009b21715744762fc484e8"
}

rule APT_APT41_CRACKSHOT {
   meta:
      description = "Detects APT41 malware CRACKSHOT"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html"
      date = "2019-08-07"
      score = 85
      hash1 = "993d14d00b1463519fea78ca65d8529663f487cd76b67b3fd35440bcdf7a8e31"
      id = "4ec34a77-dc7f-5f27-9f0a-c98438389018"
   strings:
      $x1 = ";procmon64.exe;netmon.exe;tcpview.exe;MiniSniffer.exe;smsniff.exe" ascii

      $s1 = "RunUrlBinInMem" fullword ascii
      $s2 = "DownRunUrlFile" fullword ascii
      $s3 = "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/54.0.2840.71 Safari/537.36" fullword ascii
      $s4 = "%s|%s|%s|%s|%s|%s|%s|%dx%d|%04x|%08X|%s|%s" fullword ascii
   condition:
      uint16(0) == 0x5a4d and filesize < 250KB and ( 1 of ($x*) or 2 of them )
}

rule APT_APT41_POISONPLUG_2 {
   meta:
      description = "Detects APT41 malware POISONPLUG"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html"
      date = "2019-08-07"
      score = 70
      hash1 = "0055dfaccc952c99b1171ce431a02abfce5c6f8fb5dc39e4019b624a7d03bfcb"
      id = "572782bb-180a-40c1-af8a-580ceea0b76e"
   strings:
      $s1 = "ma_lockdown_service.dll" fullword wide
      $s2 = "acbde.dll" fullword ascii
      $s3 = "MA lockdown Service" fullword wide
      $s4 = "McAfee Agent" fullword wide
   condition:
      uint16(0) == 0x5a4d and filesize < 11000KB and all of them
}

rule APT_APT41_POISONPLUG {
   meta:
      description = "Detects APT41 malware POISONPLUG"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html"
      date = "2019-08-07"
      score = 80
      hash1 = "2eea29d83f485897e2bac9501ef000cc266ffe10019d8c529555a3435ac4aabd"
      hash2 = "5d971ed3947597fbb7e51d806647b37d64d9fe915b35c7c9eaf79a37b82dab90"
      hash3 = "f4d57acde4bc546a10cd199c70cdad09f576fdfe66a36b08a00c19ff6ae19661"
      hash4 = "3e6c4e97cc09d0432fbbbf3f3e424d4aa967d3073b6002305cd6573c47f0341f"
      id = "f42bffeb-a535-4e32-906f-f2fc98ab4efc"
   strings:
      $s1 = "TSMSISrv.DLL" fullword wide
      $s2 = "[-]write failed[%d]" fullword ascii
      $s3 = "[-]load failed" fullword ascii
      $s4 = "Remote Desktop Services" fullword wide
   condition:
      uint16(0) == 0x5a4d and filesize < 10000KB and (
         pe.imphash() == "1b074ef7a1c0888ef31337c8ad2f2e0a" or
         2 of them
      )
}

rule APT_APT41_HIGHNOON {
   meta:
      description = "Detects APT41 malware HIGHNOON"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html"
      date = "2019-08-07"
      score = 85
      hash1 = "63e8ed9692810d562adb80f27bb1aeaf48849e468bf5fd157bc83ca83139b6d7"
      hash2 = "4aa6970cac04ace4a930de67d4c18106cf4004ba66670cfcdaa77a4c4821a213"
      id = "6611fb04-7237-52d1-b29f-941c3853aeca"
   strings:
      $x1 = "workdll64.dll" fullword ascii

      $s1 = "\\Fonts\\Error.log" ascii
      $s2 = "[%d/%d/%d/%d:%d:%d]" fullword ascii
      $s3 = "work_end" fullword ascii
      $s4 = "work_start" fullword ascii
      $s5 = "\\svchost.exe" ascii
      $s6 = "LoadAppInit_DLLs" fullword ascii
      $s7 = "netsvcs" fullword ascii
      $s8 = "HookAPIs ...PID %d " fullword ascii
      $s9 = "SOFTWARE\\Microsoft\\HTMLHelp" fullword ascii
      $s0 = "DllMain_mem" fullword ascii
      $s10 = "%s\\NtKlRes.dat" fullword ascii
      $s11 = "Global\\%s-%d" fullword ascii
   condition:
      uint16(0) == 0x5a4d and filesize < 2000KB and ( 1 of ($x*) or 4 of them )
}

rule APT_APT41_HIGHNOON_2 {
   meta:
      description = "Detects APT41 malware HIGHNOON"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html"
      date = "2019-08-07"
      hash1 = "79190925bd1c3fae65b0d11db40ac8e61fb9326ccfed9b7e09084b891089602d"
      id = "1e48d859-2da9-583e-80e5-8d59054cfb85"
   strings:
      $x1 = "H:\\RBDoor\\" ascii

      $s1 = "PlusDll.dll" fullword ascii
      $s2 = "ShutDownEvent.dll" fullword ascii
      $s3 = "\\svchost.exe" ascii
   condition:
      uint16(0) == 0x5a4d and filesize < 600KB and (
         pe.imphash() == "b70358b00dd0138566ac940d0da26a03" or
         pe.exports("DllMain_mem") or
         $x1 or 3 of them
      )
}

rule APT_APT41_HIGHNOON_BIN {
   meta:
      description = "Detects APT41 malware HIGHNOON.BIN"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html"
      date = "2019-08-07"
      score = 90
      hash1 = "490c3e4af829e85751a44d21b25de1781cfe4961afdef6bb5759d9451f530994"
      hash2 = "79190925bd1c3fae65b0d11db40ac8e61fb9326ccfed9b7e09084b891089602d"
      id = "c8bd62b4-b882-5c04-aace-76dd4a21a784"
   strings:
      $s1 = "PlusDll.dll" fullword ascii
      $s2 = "\\Device\\PORTLESS_DeviceName" wide
      $s3 = "%s%s\\Security" fullword ascii
      $s4 = "%s\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" fullword ascii
      $s5 = "%s%s\\Enum" fullword ascii
   condition:
      uint16(0) == 0x5a4d and filesize < 600KB and (
         pe.imphash() == "b70358b00dd0138566ac940d0da26a03" or
         3 of them
      )
}

rule APT_APT41_HIGHNOON_BIN_2 {
   meta:
      description = "Detects APT41 malware HIGHNOON.BIN"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html"
      date = "2019-08-07"
      score = 85
      hash1 = "63e8ed9692810d562adb80f27bb1aeaf48849e468bf5fd157bc83ca83139b6d7"
      hash2 = "c51c5bbc6f59407286276ce07f0f7ea994e76216e0abe34cbf20f1b1cbd9446d"
      id = "37d6a44d-7811-5e87-84e2-b2a8b3da3124"
   strings:
      $x1 = "\\Double\\Door_wh\\" ascii
      $x2 = "[Stone] Config --> 2k3 TCP Positive Logout." fullword ascii
      $x3 = "\\RbDoorX64.pdb" ascii
      $x4 = "RbDoor, Version 1.0" fullword wide
      $x5 = "About RbDoor" fullword wide
   condition:
      uint16(0) == 0x5a4d and filesize < 2000KB and 1 of them
}

rule APT_APT41_RevokedCert_Aug19_1 {
   meta:
      description = "Detects revoked certificates used by APT41 group"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.fireeye.com/blog/threat-research/2019/08/apt41-dual-espionage-and-cyber-crime-operation.html"
      date = "2019-08-07"
      modified = "2026-12-18"
      score = 60
      id = "f107cc42-58ec-500d-b1c3-27e9e00826aa"
   strings:
      $xc1 = { 0B 72 79 06 8B EB 15 FF E8 06 0D 2C 56 15 3C 35 }  /* certificate serial */
      $xc2 = { 63 66 A9 AC 97 DF 4D E1 73 66 94 3C 9B 29 1A AA }  /* certificate serial */
      $xc3 = { 01 00 00 00 00 01 30 73 85 F7 02 }  /* certificate serial */
      $xc4 = { 14 0D 2C 51 5E 8E E9 73 9B B5 F1 B2 63 7D C4 78 }  /* certificate serial */
      $xc5 = { 7B D5 58 18 C5 97 1B 63 DC 45 CF 57 CB EB 95 0B }  /* certificate serial */
      $xc6 = { 53 0C E1 4C 81 F3 62 10 A1 68 2A FF 17 9E 25 80 }  /* certificate serial */
      $xc7 = { 54 C6 C1 40 6F B4 AC B5 D2 06 74 E9 93 92 C6 3E }  /* certificate serial */
      $xc8 = { FD F2 83 7D AC 12 B7 BB 30 AD 05 8F 99 9E CF 00 }  /* certificate serial */
      $xc9 = { 18 63 79 57 5A 31 46 E2 6B EF C9 0A 58 0D 1B D2 }  /* certificate serial */
      $xc10 = { 5C 2F 97 A3 1A BC 32 B0 8C AC 01 00 59 8F 32 F6 }  /* certificate serial */
      $xc11 = { 4C 0B 2E 9D 2E F9 09 D1 52 70 D4 DD 7F A5 A4 A5 }  /* certificate serial */
      $xc12 = { 58 01 5A CD 50 1F C9 C3 44 26 4E AC E2 CE 57 30 }  /* certificate serial */
      $xc13 = { 47 6B F2 4A 4B 1E 9F 4B C2 A6 1B 15 21 15 E1 FE }  /* certificate serial */
      $xc14 = { 30 D3 C1 67 26 5B 52 0C B8 7F 25 84 4F 95 CB 04 }  /* certificate serial */
      $xc15 = { 1E 52 BB F5 C9 0E C1 64 D0 5B E0 E4 16 61 52 5F }  /* certificate serial */
      $xc16 = { 25 F8 78 22 DE 56 D3 98 21 59 28 73 EA 09 CA 37 }  /* certificate serial */
      $xc17 = { 67 24 34 0D DB C7 25 2F 7F B7 14 B8 12 A5 C0 4D }  /* certificate serial */
   condition:
      uint16(0) == 0x5a4d
      and pe.number_of_signatures > 0
      and 1 of ($xc*) in (filesize - 50000..filesize)
}

rule APT_APT41_CN_ELF_Speculoos_Backdoor {
   meta:
      description = "Detects Speculoos Backdoor used by APT41"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://unit42.paloaltonetworks.com/apt41-using-new-speculoos-backdoor-to-target-organizations-globally/"
      date = "2020-04-14"
      modified = "2026-12-21"
      score = 90
      hash1 = "6943fbb194317d344ca9911b7abb11b684d3dca4c29adcbcff39291822902167"
      hash2 = "99c5dbeb545af3ef1f0f9643449015988c4e02bf8a7164b5d6c86f67e6dc2d28"
      id = "efe2b368-33af-5382-a5f0-0e7dd7f4dea4"
   strings:
      $xs1 = { 2F 70 72 69 76 61 74 65 2F 76 61 72 00 68 77 2E 70 68 79 73 6D 65 6D 00 68 77 2E 75 73 65 72 6D 65 6D 00 4E 41 2D 4E 41 2D 4E 41 2D 4E 41 2D 4E 41 2D 4E 41 00 6C 6F 30 00 00 00 00 25 30 32 78 2D 25 30 32 78 2D 25 30 32 78 2D 25 30 32 78 2D 25 30 32 78 2D 25 30 32 78 0A 00 72 00 4E 41 00 75 6E 61 6D 65 20 2D 76 }
      $xs2 = { 50 4F 53 54 20 68 74 74 70 3A 2F 2F 25 73 3A 25 64 2F 25 78 20 48 54 54 50 2F 31 2E 31 0D 0A 25 73 0D 0A 43 6F 6E 74 65 6E 74 2D 4C 65 6E 67 74 68 3A 20 32 0D 0A }  // suppress: text_as_hex

      $xop1 = { 8B 45 ?? 48 98 48 89 C2 48 8B 45 ?? 48 8D 34 02 8B 45 ?? 48 98 48 89 C2 48 8B 45 ?? 48 8D 04 02 0F B6 00 89 C1 8B 55 ?? 89 D0 C1 E0 ?? 29 D0 31 C8 88 06 83 45 }
      $xop2 = { 48 63 F1 29 CA 32 54 35 ?? 8D 48 ?? 41 39 CD 41 88 14 37 0F 8E ?? ?? ?? ?? 8D 14 CD ?? ?? ?? ?? 48 63 F1 29 CA 32 54 35 ?? 8D 48 ?? 41 39 CD 41 88 14 37 0F 8E ?? ?? ?? ?? 8D 14 CD ?? ?? ?? ?? 48 63 F1 29 CA 32 54 35 }

      $sa1 = "badshell" ascii fullword
      $sa2 = "hw.physmem" ascii fullword
      $sa3 = "machdep.tsc_freq" ascii fullword
      $sa4 = "/usr/sbin/config.bak" ascii fullword
      $sa5 = "enter MessageLoop..." ascii fullword
      $sa6 = "exit StartCBProcess..." ascii fullword
      $sa7 = { 72 6D 20 2D 72 66 20 22 25 73 22 00 2F 70 72 6F 63 2F }

      $sb1 = "FishDiskDownload" ascii
      $sb2 = "FishDiskSimpleControl" ascii
      $sb3 = "SingleSend" ascii
      $sb4 = "CollectSystemInfo" ascii
      $sb5 = "SendAllProcessInfo" ascii

      $sc1 = "/tmp/kickass.pid" ascii
      $sc2 = "KickAss.cpp" ascii
      $sc3 = "cat /etc/redhat-release" ascii
      $sc4 = "/proc/self/exe" ascii
      $sc5 = "User-Agent: Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/65.0.3325.146 Safari/537.36" ascii
   condition:
      uint16(0) == 0x457f
      and filesize < 2MB
      and (
         1 of ($x*)
         or 4 of ($sa*)
         or 4 of ($sb*)
         or 3 of ($sc*)
      )
}
