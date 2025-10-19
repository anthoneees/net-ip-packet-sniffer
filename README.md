# net-ip-sniffer

A simple IP packet sniffer written in Go using raw sockets.  
This project captures and parses packets at the network layer to help understand how data moves across the Internet stack.

---

## Concepts Covered
- Raw sockets and privileged network access
- Ethernet and IP header parsing
- Packet structure at the Data Link and Network layers
- Endianness and byte-level data manipulation in Go

---

## How It Works
The program:
1. Opens a raw socket using `syscall.Socket()`
2. Reads raw packets from the network interface
3. Parses Ethernet, IPv4, and protocol headers
4. Displays packet metadata like:
   - Source & destination IPs
   - TTL
   - Protocol (TCP, UDP, ICMP)
   - Packet length

---

## Example Usage
`
sudo go run main.go

## Output 
Ethernet Frame:
  Src MAC: 
  Dest MAC: 
  EtherType: 
IPv4 Packet:
  Src IP: 
  Dest IP: 
  Protocol:
UDP Datagram:
  Src Port: 
  Dest Port: 
  Payload Length: 
