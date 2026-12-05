# Linux XDP compatibility

| Area | Current support |
|---|---|
| Control plane | Go CLI with offline checking and planning on Linux and Windows. |
| Dataplane | Little-endian Linux amd64 and arm64. Linux 6.12.115 passed the verifier and live veth tests in guests on both architectures. |
| Modes | Native driver XDP and generic skb-based XDP. Each mode was tested on veth. |
| Policy | One ordered, stateless ingress chain per interface, with up to 64 expanded match entries. |
| Persistence | Kernel pins keep links attached after CLI exit. Restore the policy at boot after configuring bpffs and the interface. |

Native mode depends on the interface driver and configuration. Existing software XDP attachments can conflict. Visible VLAN tags can be matched, while VLAN tags stripped before the hook are outside the parser's frame input. Multi-buffer XDP frames, hardware offload, nftables-compatible conntrack, NAT, reject packets, and egress policy require other mechanisms.

Physical NIC support, broader kernel coverage, and performance measurements are release engineering work. [Recorded verification](https://github.com/najuaircrack/terrabpf/blob/main/docs/verification.md) · [Engineering plan](https://github.com/najuaircrack/terrabpf/blob/main/docs/PLAN.md)
