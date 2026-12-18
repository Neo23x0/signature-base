
rule SUSP_ELF_LNX_UPX_Compressed_File {
   meta:
      description = "Detects a suspicious ELF binary with UPX compression"
      author = "Florian Roth (Nextron Systems)"
      reference = "Internal Research"
      date = "2018-12-12"
      modified = "2026-12-03"
      score = 40
      hash1 = "038ff8b2fef16f8ee9d70e6c219c5f380afe1a21761791e8cbda21fa4d09fdb4"
      id = "078937de-59b3-538e-a5c3-57f4e6050212"
   strings:
      $x1 = "UPX!"

      $s1 = "PROT_EXEC|PROT_WRITE failed." ascii fullword
      $s2 = "$Id: UPX" ascii fullword
      $s3 = "$Info: This file is packed with the UPX executable packer" ascii

      $fp1 = "check your UCL installation !"
   condition:
      uint32be(0) == 0x7f454c46
      and filesize > 30720
      and (
         2 of ($s*)
         or $x1 in (0..800)
      )
      and not 1 of ($fp*)
}
