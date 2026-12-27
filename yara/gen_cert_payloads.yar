rule SUSP_certificate_payload {
   meta:
      description = "Detects payloads that pretend to be certificates"
      date = "2018/08/02"
      modified = "2026-12-27"
      author = "Didier Stevens, Florian Roth"
      reference = "https://blog.nviso.be/2018/08/02/powershell-inside-a-certificate-part-3/"
      score = 50
      id = "6f1fe410-591a-5a59-a683-67cad9777dfe"
   strings:
      $re1 = /^-----BEGIN CERTIFICATE-----\s{0,30}[^\sM]/

      $fp1 = "replace it with the PEM-encoded root certificate"
      $fp2 = "-----BEGIN CERTIFICATE-----\\<snip>"
   condition:
      filesize > 200  // exclude ca-file fixtures
      and $re1
      and not 1 of ($fp*)
}
