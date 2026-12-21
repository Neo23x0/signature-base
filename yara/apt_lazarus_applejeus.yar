/*
   Yara Rule Set
   Author: Florian Roth
   Date: 2018-08-24
   Identifier: Lazarus - Operation Applejeus
   Reference: https://securelist.com/operation-applejeus/87553/
*/

/* Rule Set ----------------------------------------------------------------- */

import "pe"

rule APT_Lazarus_Aug18_Downloader_1 {
   meta:
      description = "Detects Lazarus Group Malware Downloadery"
      license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://securelist.com/operation-applejeus/87553/"
      date = "2018-08-24"
      hash1 = "d555dcb6da4a6b87e256ef75c0150780b8a343c4a1e09935b0647f01d974d94d"
      hash2 = "bdff852398f174e9eef1db1c2d3fefdda25fe0ea90a40a2e06e51b5c0ebd69eb"
      hash3 = "e2199fc4e4b31f7e4c61f6d9038577633ed6ad787718ed7c39b36f316f38befd"
      id = "f536db7b-b645-522f-b750-6431878d2e31"
   strings:
      $x1 = "H:\\DEV\\TManager\\" ascii
      $x2 = "\\Release\\dloader.pdb" ascii
      $x3 = "Z:\\jeus\\"
      $x4 = "\\Debug\\dloader.pdb" ascii
      $x5 = "Moz&Wie;#t/6T!2yW29ab@ad%Df324V$Yd" fullword ascii

      $s1 = "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0)" fullword ascii
      $s2 = "Error protecting memory page" fullword ascii
   condition:
      uint16(0) == 0x5a4d and filesize < 500KB and (
         ( 1 of ($x*) or 2 of them )
      )
}

rule APT_Lazarus_Aug18_1 {
   meta:
      description = "Detects Lazarus Group Malware"
      license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://securelist.com/operation-applejeus/87553/"
      date = "2018-08-24"
      hash1 = "ef400d73c6920ac811af401259e376458b498eb0084631386136747dfc3dcfa8"
      hash2 = "1b8d3e69fc214cb7a08bef3c00124717f4b4d7fd6be65f2829e9fd337fc7c03c"
      id = "fda4970a-2787-5e9c-9944-a6222145f4a7"
   strings:
      $s1 = "mws2_32.dll" fullword wide
      $s2 = "%s.bat" fullword wide
      $s3 = "%s%s%s \"%s > %s 2>&1\"" fullword wide
      $s4 = "Microsoft Corporation. All rights reserved." fullword wide
      $s5 = "ping 127.0.0.1 -n 3" fullword wide
   condition:
      uint16(0) == 0x5a4d and filesize < 500KB and (
         pe.imphash() == "3af996e4f960108533e69b9033503f40" or
         4 of them
      )
}

rule APT_Lazarus_Aug18_2 {
   meta:
      description = "Detects Lazarus Group Malware"
      license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://securelist.com/operation-applejeus/87553/"
      date = "2018-08-24"
      hash1 = "8ae766795cda6336fd5cad9e89199ea2a1939a35e03eb0e54c503b1029d870c4"
      hash2 = "d3ef262bae0beb5d35841d131b3f89a9b71a941a86dab1913bda72b935744d2e"
      id = "3c77d603-6443-5e78-8a8a-a89112619aa6"
   strings:
      $s1 = "vAdvapi32.dll" fullword wide
      $s2 = "lws2_32.dll" fullword wide
      $s3 = "%s %s > \"%s\" 2>&1" fullword wide
      $s4 = "Not Service" fullword wide
      $s5 = "ping 127.0.0.1 -n 3" fullword wide
   condition:
      uint16(0) == 0x5a4d and filesize < 600KB and (
         4 of them
      )
}

rule APT_FallChill_RC4_Keys {
   meta:
      license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
      author = "Florian Roth (Nextron Systems)"
      description = "Detects FallChill RC4 keys"
      reference = "https://securelist.com/operation-applejeus/87553/"
      date = "2018-08-21"
      modified = "2026-12-21"
      id = "ead7d84c-91aa-58b0-af3b-1211b0bde864"
   strings:
      /* MOV POS 4BYTE-OF-KEY */
      $cod0 = { C7 ?? ?? DA E1 61 FF C7 ?? ?? 0C 27 95 87 C7 ?? ?? 17 57 A4 D6 C7 ?? ?? EA E3 82 2B }
      $cod1 = { C7 ?? ?? 6C B3 4A F5 C7 ?? ?? 51 B3 FB 63 C7 ?? ?? DF 6C 9B 86 C7 ?? ?? 90 0C F0 44 }
      $cod2 = { C7 ?? ?? 21 69 4C 8D C7 ?? ?? B6 23 4D F7 C7 ?? ?? 41 02 E8 B5 C7 ?? ?? 99 4B 76 27 }
      $cod3 = { C7 ?? ?? 5A D7 D3 5F C7 ?? ?? 06 17 59 5F C7 ?? ?? 26 D5 65 A3 C7 ?? ?? B7 EB C6 D0 }
      $cod4 = { C7 ?? ?? C5 01 EA 6C C7 ?? ?? 56 BA 91 33 C7 ?? ?? C3 C2 6A 7D C7 ?? ?? 5E D4 CE 49 }
      $cod5 = { C7 ?? ?? CA FD A7 B3 C7 ?? ?? E9 A4 F8 6D C7 ?? ?? 4B D0 05 07 C7 ?? ?? 50 40 A7 12 }
      $cod6 = { C7 ?? ?? CE A1 A6 36 C7 ?? ?? 56 FB 19 9D C7 ?? ?? D5 AB 90 52 C7 ?? ?? 81 88 E8 7C }
      $cod7 = { C7 ?? ?? 6B 06 12 67 C7 ?? ?? C7 DD EB 16 C7 ?? ?? 03 68 12 8A C7 ?? ?? 93 3D 38 BE }
      $cod8 = { C7 ?? ?? 56 F5 08 8F C7 ?? ?? 48 8E 50 99 C7 ?? ?? 9E E6 CC ED C7 ?? ?? 1F 5D D6 AA }
      $cod9 = { C7 ?? ?? CD 67 96 F3 C7 ?? ?? 24 EC B7 CF C7 ?? ?? 34 BC 9B C3 C7 ?? ?? 8C E4 E6 49 }
   condition:
      uint16(0) == 0x5a4d
      and 1 of them
}
