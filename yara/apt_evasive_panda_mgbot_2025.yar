/*
   Yara Rule Set
   Author: diaomaonoble (community defensive research)
   Date: 2026-12-22
   Identifier: Evasive Panda / StormBamboo (MgBot) 2024-2025 Campaign
   Reference: https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/blob/main/threat-intel/MGBOT_2025_PUBLIC_IOCS.md
*/

rule APT_MAL_Win_EvasivePanda_MgBot_Loader_Dec26 {
   meta:
      description = "Detects Evasive Panda MgBot DLL-sideloaded loader (goopdate.dll / ClientUdpHead.dll) unpacking DPAPI+RC5 perf.dat"
      license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
      author = "diaomaonoble"
      reference = "https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/blob/main/threat-intel/MGBOT_2025_PUBLIC_IOCS.md"
      date = "2026-12-22"
      score = 80
      hash1 = "d3ebe7fb46f48025955ff9d5f11b53696c8c1120229292276eb401afbd91f5f8"
      id = "9b21e4a0-7f13-4d28-9c61-261222000001"
   strings:
      $exp_dll = "ClientUdpHead.dll" ascii fullword
      $exp1 = "GetBlacklistIndex" ascii fullword
      $exp2 = "IsBlacklistInitialized" ascii fullword
      $exp3 = "AddToStreamString" ascii fullword
      $ehome1 = "Microsoft\\eHome\\perf.dat" wide
      $ehome2 = "Microsoft\\eHome\\status.dat" wide
      $rc5_p = { 63 51 E1 B7 }
   condition:
      uint16(0) == 0x5a4d and filesize < 2MB and (
         ($exp_dll and 2 of ($exp1, $exp2, $exp3)) or
         ($ehome1 and $ehome2 and $rc5_p)
      )
}

rule APT_MAL_Win_EvasivePanda_MgBot_Core_UDP_Dec26 {
   meta:
      description = "Detects Evasive Panda MgBot unpacked UDT/UDP C2 core module (UDP.dll)"
      license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
      author = "diaomaonoble"
      reference = "https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/blob/main/threat-intel/MGBOT_2025_PUBLIC_IOCS.md"
      date = "2026-12-22"
      score = 85
      hash1 = "fb1156071d348ae3c58f63e5772089d8792d54d486e105cc17b77a287c6ace2c"
      id = "9b21e4a0-7f13-4d28-9c61-261222000002"
   strings:
      $vm1 = "Type:Vitual Machine(VMware)" wide
      $vm2 = "Type:Vitual Machine(VBox)" wide
      $typo = "Folder PATH listing form volume" wide
      $odbc = "Public\\AppData\\Local\\Microsoft\\ODBC\\Plugin" wide
      $decoy1 = "SQLGetCursorNameExW" ascii fullword
      $decoy2 = "lame_set_out_sample" ascii fullword
      $rtti1 = ".?AVCManagerObject@@" ascii
      $rtti2 = ".?AVCUDTCC@@" ascii
      $xor_tag = { 33 39 22 39 3E 3D 31 58 }
   condition:
      uint16(0) == 0x5a4d and filesize < 5MB and (
         2 of ($vm1, $vm2, $typo, $odbc) or
         ($decoy1 and $decoy2 and ($rtti1 or $rtti2)) or
         ($xor_tag and ($rtti1 or $rtti2))
      )
}

rule APT_MAL_Win_EvasivePanda_MgBot_Plugins_2024_2025_Dec26 {
   meta:
      description = "Detects Evasive Panda MgBot 2024-2025 stealer plugins (wcdbcrk, agentpwd, qmsdp, sebasek, prsm, cbmrpa)"
      license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
      author = "diaomaonoble"
      reference = "https://github.com/diaomaonoble/mgbot-endpoint-audit-kit/blob/main/threat-intel/MGBOT_2025_PUBLIC_IOCS.md"
      date = "2026-12-22"
      score = 80
      hash1 = "a48b69bab4c85a1aae4d7d86109760d427ee72d1e0cefe9182e4d3bc3d08f019"
      hash2 = "14a76e9734aa74c11cbe18d035dcb1d584319f9c9bb3725f59a1a28bb4614cf7"
      hash3 = "e4dfdfee9ef1b0ac9555876a45949ca4731d2df7c4d23330305f47f3bc419788"
      hash4 = "0746d65531c221e56e17b5dac50b6a37571bbe280a1ae0e437867544a792dd9d"
      id = "9b21e4a0-7f13-4d28-9c61-261222000003"
   strings:
      $abi1 = "ModuleStart" ascii fullword
      $abi2 = "ModuleStart64" ascii fullword
      $pdb1 = "Mycj\\GetpwdAndScanlog" ascii nocase
      $pwd1 = "45aaAbcee89E_54ddfE" ascii
      $bssl = "pc_jin\\Desktop\\boringssl" ascii nocase
      $typo_exp = "MangerPath" ascii fullword
      $w64 = "ReadProcessMemory64" ascii fullword
      $rtti_pe = ".?AVPEAnalysisFromMemory@@" ascii
      $n1 = "wcdbcrk.dll" ascii fullword
      $n2 = "qmsdp.dll" ascii fullword
      $n3 = "UsbMovePl.dll" ascii fullword
      $n4 = "pRsm.dll" ascii fullword
      $n5 = "Cbmrpa.dll" ascii fullword
      $n6 = "Kstrcs.dll" ascii fullword
      $n7 = "MaGoo.dll" ascii fullword
      $n8 = "mailLFPassword.dll" ascii fullword
   condition:
      uint16(0) == 0x5a4d and filesize < 5MB and (
         $pwd1 or $pdb1 or
         ($abi1 and $abi2 and (any of ($n*) or $bssl or ($typo_exp and $w64) or ($rtti_pe and $w64)))
      )
}
