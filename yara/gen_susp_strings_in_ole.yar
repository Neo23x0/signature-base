
rule MAL_RTF_Embedded_OLE_PE {
   meta:
      description = "Detects a suspicious string often used in PE files in a hex encoded object stream"
      license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
      author = "Florian Roth (Nextron Systems)"
      reference = "https://www.nextron-systems.com/2018/01/22/creating-yara-rules-detect-embedded-exe-files-ole-objects/"
      date = "2018-01-22"
      modified = "2026-11-30"
      score = 65
      hash = "1786748deef2057c06e9d90038eac19ec55fb63ec2e1a5e82ebf4c669e7d1bab"
      id = "20044f08-9574-5baf-b91e-47613e490d62"
   strings:
      $s1 = "[Content_Types]"

      $r1 = { 84 10 0C 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
      /* Hex encoded strings */
      /* This program cannot be run in DOS mode */
      $a1 = "546869732070726f6772616d2063616e6e6f742062652072756e20696e20444f53206d6f6465" ascii
      /* KERNEL32.dll */
      $a2 = "4b45524e454c33322e646c6c" ascii
      /* C:\fakepath\ */
      $a3 = "433a5c66616b65706174685c" ascii
      /* DOS Magic Header */

      $am3 = "4d5a40000100000006000000ffff"
      $am2 = "4d5a50000200000004000f00ffff"
      $am1 = "4d5a90000300000004000000ffff"

      $fp1 = "Content-Transfer-Encoding:" ascii fullword
      $fp2 = "636c616d2e657865"
   condition:
      (
         // OfficeDoc private rule
         uint32be(0) == 0x9081000  // XLS
         // uint32be(0) == 0x25504446 or // PDF
         // DOCX, XLSX, PPTX - Microsoft Office Open XML Format (OOXML)
         or (
            uint32be(0) == 0x504b0304
            and $s1 in (0..100)
         )
         or uint32be(0) == 0x7b5c7274  // RTF
         or (
            // DOC, DOT, PPS, PPT, XLA, XLS, WIZ
            uint32be(0) == 0xd0cf11e0
            and not $r1
         )
         or uint32be(512) == 0xeca5c100  // DOC
         or uint32be(512) == 0xa0461df0  // PPT
         or uint32be(512) == 0xf00e803  // PPT
      )
      and 1 of ($a*)
      and not 1 of ($fp*)
}
