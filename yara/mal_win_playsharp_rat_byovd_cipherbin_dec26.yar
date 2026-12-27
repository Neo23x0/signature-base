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
      $key_movabs_rax = { 48 B8 41 4D 4C 41 59 4C 4F 48 }
      $key_raw_le = { 41 4D 4C 41 59 4C 4F 48 }
      $sec_bootc = ".bootc" ascii fullword
      $sec_bootp = ".bootp" ascii fullword
      $sec_sharp = ".sharp" ascii fullword
      $sec_fptable = ".fptable" ascii fullword
   condition:
      uint16(0) == 0x5a4d
      and ($key_movabs_rax or $key_raw_le)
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
      $s_mtx = "PlaySharpCore.Mtx" ascii wide
      $s_dll = "PlaySharpCore.dll" ascii wide
      $s_env = "PS_NO_AUTOSPREAD" ascii wide
      $s_ransom_hdr = "PSAES256" ascii wide
      $s_ransom_ext = ".pslocked" ascii wide
      $s_beacon = "/api/v1/beacon" ascii wide
      $s_hdr = "X-PS-Key" ascii wide
      $s_uefi = "bootmgfw.efi" ascii wide
   condition:
      uint16(0) == 0x5a4d
      and filesize < 15MB
      and 3 of ($s_*)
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
      $x1 = "\Device\Miy0mi" wide
      $x2 = "\DosDevices\Miy0mi" wide
      $x3 = "\Device\Mi4ra" wide
      $x4 = "\DosDevices\Mi4ra" wide
      $x5 = "RivaTesu\OneDrive\Documents\GitHub\My\Driver\x64\Release\Driver.pdb" ascii
      $imp1 = "MmMapIoSpaceEx" ascii fullword
      $imp2 = "MmCopyMemory" ascii fullword
      $imp3 = "MmGetPhysicalMemoryRanges" ascii fullword
      $imp4 = "RtlFindExportedRoutineByName" ascii fullword
   condition:
      uint16(0) == 0x5a4d
      and filesize < 5MB
      and (
         1 of ($x*)
         and 2 of ($imp*)
      )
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
      $w1 = "\Driver\storahci" wide
   condition:
      uint16(0) == 0x5a4d
      and filesize < 500KB
      and (
         ($pdb and 2 of ($s*))
         or (all of ($s*) and $w1)
      )
}

rule MAL_Win_PlaySharp_DriverPlaySharp_Beta_Dec26 {
   meta:
      description = "Detects unsigned PlaySharp Stage-2 companion kernel driver (DriverPlaySharp_Beta.sys / DriverPlaySharp.sys) importing FLTMGR and WFP APIs"
      author = "ccsimplyspolit"
      date = "2026-12-27"
      reference = "https://github.com/magicsword-io/LOLDrivers/issues/544"
      hash = "e5acc73c4e4a0066ee8076e36c90b2a9018707e1856aa944ab0191632ccdb82b"
      score = 75
      id = "6c4a1d92-3f80-4e17-b5a2-8d9e0f2c4a78"
   strings:
      $sec = "fothk" ascii
      $flt_sys = "FLTMGR.SYS" ascii nocase
      $flt1 = "FltGetFilterFromName" ascii fullword
      $flt2 = "FltEnumerateInstances" ascii fullword
      $wfp_sys = "fwpkclnt.sys" ascii nocase
      $wfp1 = "FwpmEngineOpen0" ascii fullword
      $wfp2 = "FwpmFilterAdd0" ascii fullword
      $wfp3 = "FwpmProviderAdd0" ascii fullword
      $nt1 = "PsInitialSystemProcess" ascii fullword
      $nt2 = "RtlIpv4StringToAddressExA" ascii fullword
   condition:
      uint16(0) == 0x5a4d
      and filesize < 2MB
      and $sec
      and $flt_sys
      and $wfp_sys
      and all of ($flt1, $flt2, $wfp1, $wfp2, $wfp3, $nt1, $nt2)
}
