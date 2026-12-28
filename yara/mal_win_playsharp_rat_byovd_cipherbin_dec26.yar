/*
   YARA Rule Set
   Author: ccsimplyspolit
   Date: 2026-12-27
   Identifier: PlaySharp RAT / CipherBin Packer / WHCP BYOVD & UEFI Rootkit
   Reference: https://github.com/magicsword-io/LOLDrivers/issues/544
*/

rule MAL_Win_PlaySharp_CipherBin_HOLYALMA_Packer_Dec26 {
   meta:
      description = "Detects PlaySharp commercial loaders and packed cheatcore.dll RAT/ransomware/wiper protected by the custom CipherBin .bootc/.bootp HOLYALMA 64-bit XOR packer"
      author = "ccsimplyspolit"
      date = "2026-12-27"
      reference = "https://github.com/magicsword-io/LOLDrivers/issues/544"
      hash = "ad961b8f57514907a08a679db56202b53069da8bfcc558c309a96338a403b119"
      hash2 = "617aa6d5711e098697fd11fc2e1005370bff03277deebdbac8cbb6df2e0d06ca"
      score = 80
      id = "8f4b2c1e-7d3a-4e9b-9c12-5a6f8e0d1b2c"
   strings:
      $key_raw_le = { 41 4D 4C 41 59 4C 4F 48 }
      $sec_bootc = ".bootc" ascii
      $sec_bootp = ".bootp" ascii
      $sec_sharp = ".sharp" ascii
      $sec_fptable = ".fptable" ascii
   condition:
      uint16(0) == 0x5a4d
      and $key_raw_le
      and 2 of ($sec_*)
}

rule MAL_Win_PlaySharp_CheatCore_RAT_Wiper_Dec26 {
   meta:
      description = "Detects unpacked PlaySharp x64 RAT (PlaySharpCore.dll / cheatcore.dll) featuring DPAPI browser and crypto wallet stealer, PSAES256 .pslocked ransomware, and UEFI bootmgfw.efi wiper"
      author = "ccsimplyspolit"
      date = "2026-12-27"
      reference = "https://bazaar.abuse.ch/sample/c16ef9cf0f11917b37f4ccdd5136a4e09023cd2748e08a5f8760aac656ca4585/"
      hash = "c16ef9cf0f11917b37f4ccdd5136a4e09023cd2748e08a5f8760aac656ca4585"
      score = 85
      id = "3a9d7e54-1c2b-4f88-b5e1-9d0c4a2f7e81"
   strings:
      $s1 = "PlaySharp Cheat Core" ascii
      $s2 = "PS-HWID-SALT-2026-V2" ascii
      $s3 = "\\PlaySharp\\PlaySharpCore.cfg" ascii
   condition:
      uint16(0) == 0x5a4d
      and filesize < 15MB
      and all of them
}

rule MAL_Win_PlaySharp_BYOVD_Miy0mi_Mi4ra_Dec26 {
   meta:
      description = "Detects Microsoft WHCP attestation-signed PlaySharp BYOVD kernel mapper drivers (Miy0mi and Mi4ra)"
      author = "ccsimplyspolit"
      date = "2026-12-27"
      reference = "https://github.com/magicsword-io/LOLDrivers/issues/544"
      hash = "f9e055ed6a3f7068cb641b066da715f8c82634db12c450380d79643d9c82b226"
      hash2 = "cfe0dbae2e7fe8efdc6ecbde3708e34c7dd1bb0e2a610e5f60f91abe85628cce"
      score = 80
      id = "2b7e8f14-9c31-4a5d-8e2f-6a1d9c4b0e31"
   strings:
      $x1 = "\\Device\\Miy0mi" wide
      $x2 = "\\DosDevices\\Miy0mi" wide
      $x3 = "\\Device\\Mi4ra" wide
      $x4 = "\\DosDevices\\Mi4ra" wide
      $x5 = "RivaTesu\\OneDrive\\Documents\\GitHub\\My\\Driver\\x64\\Release\\Driver.pdb" ascii
   condition:
      uint16(0) == 0x5a4d
      and filesize < 5MB
      and 1 of them
}

rule MAL_Win_PlaySharp_DrvCooler_UEFI_Rootkit_Dec26 {
   meta:
      description = "Detects unsigned PlaySharp Ring-0 UEFI NVRAM and PiDDBCacheTable rootkit (r0.b83e2d61.sys / DrvCooler.pdb)"
      author = "ccsimplyspolit"
      date = "2026-12-27"
      reference = "https://github.com/magicsword-io/LOLDrivers/issues/544"
      hash = "8d55a992efad3db2af0313844db57ae0d748de3721118c50c5d0094bcf1c2506"
      score = 85
      id = "5e91b4c2-8a3f-4d72-b10e-7c4d9f2a6b83"
   strings:
      $pdb = "DrvCooler.pdb" ascii
      $s1 = "ExSetFirmwareEnvironmentVariable" ascii fullword
      $s2 = "ExGetFirmwareEnvironmentVariable" ascii fullword
      $s3 = "RtlDeleteElementGenericTableAvl" ascii fullword
      $s4 = "MmMapIoSpace" ascii fullword
      $s5 = "MmCopyMemory" ascii fullword
      $w1 = "\\Driver\\storahci" wide
   condition:
      uint16(0) == 0x5a4d
      and filesize < 500KB
      and (
         ($pdb and 2 of ($s*))
         or (all of ($s*) and $w1)
      )
}
