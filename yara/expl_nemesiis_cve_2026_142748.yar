rule LOG_EXPL_NemesIIS_CVE_2026_142748_Request_Dec26 {
   meta:
      description = "Detects NemesIIS (CVE-2026-142748) exploit requests in IIS, HTTPERR, load balancer and WAF logs and in ASP.NET event log entries, except requests answered with status 404"
      author = "Florian Roth, X__Junior"
      date = "2026-12-09"
      reference = "https://www.slcyber.io/research/nemesiis-writeup"
      score = 80
      id = "5d4dd8fc-4260-4777-9ca6-0e4f6d80e861"
   strings:
      $xa1 = ",1)%E2%80%A8" ascii nocase
      $xa2 = "%2C1%29%E2%80%A8" ascii nocase
      $xa3 = ",1)%u2028" ascii nocase

      $xb1 = "%E2%80%A8Shared%20Sub%20New" ascii
      $xb2 = "%E2%80%A8%23End%20ExternalSource" ascii
      $xb3 = "%E2%80%A8%23If%20" ascii
      $xb4 = "%80%A8With%20New%20Net.WebClient%E2" ascii
      $xb5 = ").Uri)%E2%80%A8End%20With%E2" ascii

      $xc1 = "\\u201d,1)" ascii nocase
      $xc2 = "\\u201c,1)" ascii nocase
      $xc3 = "\\uFF02,1)" ascii nocase

      $xd1 = "/.../.../Windows/WinSxS/" ascii
      $xd2 = "/.../.../windows/winsxs/" ascii
      $xd3 = "/.../.../WINDOWS/WINSXS/" ascii

      $xe1 = "X-Marker: hackedhacked" ascii
      $xe2 = "%E2%80%9Chackedhacked%E2%80%9D" ascii

      $xf1 = { (E2 80 9D | E2 80 9C | EF BC 82) 2C 31 29 E2 80 (A8 | A9) }
      $xf2 = /\xE2\x80[\xA8\xA9]#(If|Const|End)\+/
      $xf3 = /\xE2\x80[\xA8\xA9]Shared\+Sub\+New/
      $xf4 = /\xE2\x80[\xA8\xA9]Dim\+r=HttpContext\.Current\.Response/
      $xf5 = /\xE2\x80[\xA8\xA9]With\+New\+Net\.WebClient/
      $xf6 = /\)\.Uri\)\xE2\x80[\xA8\xA9]End\+With/
      $xf7 = /(\xE2\x80[\x9C\x9D]|\xEF\xBC\x82)hackedhacked(\xE2\x80[\x9C\x9D]|\xEF\xBC\x82)/

      $sa1 = "/(X(" ascii
      $sa2 = "/(S(" ascii
      $sa3 = "/(A(" ascii
      $sa4 = "/(F(" ascii

      $sb1 = "..?\\..\\" ascii
      $sb2 = "..?\\\\..\\\\" ascii
      $sb3 = "..?%5C..%5C" ascii
      $sb4 = "..?%5c..%5c" ascii

      // W3C log files (IIS, HTTPERR); the LOG_ rule checks their lines
      $fp1 = " 404" ascii
   condition:
      (
         1 of ($x*)
         or (
            1 of ($sa*)
            and 1 of ($sb*)
         )
      )
      and not 1 of ($fp*)
}

rule EXPL_NemesIIS_CVE_2026_142748_Request_Dec26_1 {
   meta:
      description = "Detects NemesIIS (CVE-2026-142748) exploit requests against IIS with ASP.NET Framework in exploit code, captured requests, web server logs"
      author = "Florian Roth, X__Junior"
      date = "2026-12-09"
      reference = "https://www.slcyber.io/research/nemesiis-writeup"
      score = 75
      id = "25ccc5c6-3645-491f-9995-2fc0a18d8cd4"
   strings:
      $xa1 = ",1)%E2%80%A8" ascii nocase
      $xa2 = "%2C1%29%E2%80%A8" ascii nocase
      $xa3 = ",1)%u2028" ascii nocase

      $xb1 = "%E2%80%A8Shared%20Sub%20New" ascii
      $xb2 = "%E2%80%A8%23End%20ExternalSource" ascii
      $xb3 = "%E2%80%A8%23If%20" ascii
      $xb4 = "%80%A8With%20New%20Net.WebClient%E2" ascii
      $xb5 = ").Uri)%E2%80%A8End%20With%E2" ascii

      $xc1 = "\\u201d,1)" ascii nocase
      $xc2 = "\\u201c,1)" ascii nocase
      $xc3 = "\\uFF02,1)" ascii nocase

      $xd1 = "/.../.../Windows/WinSxS/" ascii
      $xd2 = "/.../.../windows/winsxs/" ascii
      $xd3 = "/.../.../WINDOWS/WINSXS/" ascii

      $xe1 = "X-Marker: hackedhacked" ascii
      $xe2 = "%E2%80%9Chackedhacked%E2%80%9D" ascii

      $xf1 = { (E2 80 9D | E2 80 9C | EF BC 82) 2C 31 29 E2 80 (A8 | A9) }
      $xf2 = /\xE2\x80[\xA8\xA9]#(If|Const|End)\+/
      $xf3 = /\xE2\x80[\xA8\xA9]Shared\+Sub\+New/
      $xf4 = /\xE2\x80[\xA8\xA9]Dim\+r=HttpContext\.Current\.Response/
      $xf5 = /\xE2\x80[\xA8\xA9]With\+New\+Net\.WebClient/
      $xf6 = /\)\.Uri\)\xE2\x80[\xA8\xA9]End\+With/
      $xf7 = /(\xE2\x80[\x9C\x9D]|\xEF\xBC\x82)hackedhacked(\xE2\x80[\x9C\x9D]|\xEF\xBC\x82)/

      $sa1 = "/(X(" ascii
      $sa2 = "/(S(" ascii
      $sa3 = "/(A(" ascii
      $sa4 = "/(F(" ascii

      $sb1 = "..?\\..\\" ascii
      $sb2 = "..?\\\\..\\\\" ascii
      $sb3 = "..?%5C..%5C" ascii
      $sb4 = "..?%5c..%5c" ascii

      // W3C log files (IIS, HTTPERR); the LOG_ rule checks their lines
      $ex1 = "#Fields: date time " ascii
   condition:
      (
         1 of ($x*)
         or (
            1 of ($sa*)
            and 1 of ($sb*)
         )
      )
      and not 1 of ($ex*)

}

rule EXPL_NemesIIS_CVE_2026_142748_Request_Dec26_2: SCRIPT {
   meta:
      description = "Detects NemesIIS (CVE-2026-142748) exploit requests against IIS with ASP.NET Framework in exploit code, captured requests, web server logs"
      author = "X__Junior"
      date = "2026-12-09"
      modified = "2026-12-18"
      reference = "https://www.slcyber.io/research/nemesiis-writeup"
      score = 70
      id = "7ed76921-fc24-4e4c-8dec-34be4e6401b8"
   strings:
      $sa1 = "%E2%80%9C" nocase
      $sa2 = "%E2%80%9D" nocase
      $sa3 = "%EF%BC%82" nocase
      $sa4 = { E2 80 (9D | 9C) 2C }
      $sa5 = { E2 BC 82 2C }

      $sb1 = "%E2%80%A8" nocase
      $sb2 = "%E2%80%A9" nocase
      $sb3 = { 29 E2 80 (A9 | A8) }

      $sc1 = "End%20"
      $sc2 = "End Sub"
      $sc3 = "UriBuilder"
      $sc4 = "DownloadString"
      $sc5 = "Net.WebClient"
      $sc6 = "HttpContext.Current.Response"
      $sc7 = ".Headers"
      $sc8 = "powershell%20"
      $sc9 = "(__ctrl)"
      $sc10 = "End+Sub"
      $sc11 = "powershell+"
      $sc12 = "/Windows/WinSxS/"
      $sc13 = "HttpContext.Current.Request"

      $fp1 = " 404" ascii
   condition:
      filesize < 20KB
      and 1 of ($sa*)
      and 1 of ($sb*)
      and 1 of ($sc*)
      and not 1 of ($fp*)
}

rule LOG_EXPL_NemesIIS_CVE_2026_142748_VB_Injection_Dec26 {
   meta:
      description = "Detects VB.NET code injected into a compiled ASP.NET page by NemesIIS (CVE-2026-142748) exploitation in IIS logs"
      author = "Florian Roth, X__Junior"
      date = "2026-12-09"
      reference = "https://www.slcyber.io/research/nemesiis-writeup"
      score = 70
      id = "4b84a7ae-2547-46cb-9ce0-df48c41cd45d"
   strings:
      $xa1 = { E2 80 (9D | 9C) 2C [1-6] 29 E2 80 (A8 | A9) }
      $xa2 = { E2 BC 82 2C [1-6] 29 E2 80 (A8 | A9) }

      // UTF-16LE
      $xb1 = { (1C | 1D) 20 2C 00 [2-12] 29 00 (28 | 29) 20 }
      $xb2 = { 02 FF 2C 00 [2-12] 29 00 (28 | 29) 20 }

      $fp1 = " 404" ascii
   condition:
      1 of ($x*)
      and not 1 of ($fp*)
}

rule EXPL_NemesIIS_CVE_2026_142748_VB_Injection_Dec26 {
   meta:
      description = "Detects VB.NET code injected into a compiled ASP.NET page by NemesIIS (CVE-2026-142748) exploitation in generated sources and assemblies in Temporary ASP.NET Files"
      author = "Florian Roth, X__Junior"
      date = "2026-12-09"
      reference = "https://www.slcyber.io/research/nemesiis-writeup"
      score = 70
      id = "6b1d6fd3-1a98-42f8-8d54-7bfb2bff6f9e"
   strings:
      $sa1 = { E2 80 (9C | 9D) 2C [1-6] 29 E2 80 (A8 | A9) }
      $sa2 = { EF BC 82 2C [1-6] 29 E2 80 (A8 | A9) }
      $sb1 = "#ExternalSource(\"" ascii

      // App_Web_*.dll (UTF-16LE user strings with the virtual path of the page)
      $sc1 = { (1C | 1D) 20 2C 00 [2-12] 29 00 (28 | 29) 20 }
      $sc2 = { 02 FF 2C 00 [2-12] 29 00 (28 | 29) 20 }
   condition:
      (
         uint16(0) == 0x5a4d
         and filesize < 2MB
         and 1 of ($sc*)
      )
      or (
         filesize < 2MB
         and $sb1
         and 1 of ($sa*)
      )
}
