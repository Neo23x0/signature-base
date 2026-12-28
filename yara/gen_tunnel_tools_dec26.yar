rule HKTL_Chisel_Tunnel_Dec26 {
   meta:
      description = "Detects Chisel, a Go-based fast TCP/UDP tunnel over HTTP/WebSocket often used for pivoting by threat actors"
      author = "ZweeTy23 (AI-assisted)"
      reference = "https://github.com/jpillora/chisel"
      date = "2026-12-22"
      score = 70
      id = "c63a2c17-6917-48a1-9328-be470bd52a5c"
   strings:
      $x1 = "github.com/jpillora/chisel/" ascii
      $s1 = "jpillora/chisel/share/tunnel" ascii
      $s2 = "jpillora/chisel/server" ascii
      $s3 = "jpillora/chisel/client" ascii
      $s4 = "R:socks" ascii
      $fp1 = "<html" ascii
      $fp2 = "<?xml" ascii
   condition:
      (
         uint16(0) == 0x5a4d or
         uint32(0) == 0x464c457f or
         uint32(0) == 0xfeedfacf or
         uint32(0) == 0xcffaedfe
      )
      and filesize < 30MB
      and ( $x1 or 2 of ($s*) )
      and not 1 of ($fp*)
}

rule HKTL_Ligolo_ng_Dec26 {
   meta:
      description = "Detects Ligolo-ng, a Go-based tunneling/pivoting tool that uses a TUN interface, often used in intrusions"
      author = "ZweeTy23 (AI-assisted)"
      reference = "https://github.com/nicocha30/ligolo-ng"
      date = "2026-12-22"
      score = 70
      id = "fead5a63-3fff-44d8-b5e6-f02969df874c"
   strings:
      $x1 = "github.com/nicocha30/ligolo-ng/" ascii
      $s1 = "ligolo-ng/pkg/agent" ascii
      $s2 = "ligolo-ng/pkg/proxy" ascii
      $s3 = "ligolo-ng/pkg/relay" ascii
      $s4 = "ligolo-ng/cmd/agent" ascii
      $fp1 = "<html" ascii
      $fp2 = "<?xml" ascii
   condition:
      (
         uint16(0) == 0x5a4d or
         uint32(0) == 0x464c457f or
         uint32(0) == 0xfeedfacf or
         uint32(0) == 0xcffaedfe
      )
      and filesize < 30MB
      and ( $x1 or 2 of ($s*) )
      and not 1 of ($fp*)
}
