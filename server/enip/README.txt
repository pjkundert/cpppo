                       ━━━━━━━━━━━━━━━━━━━━━━━━━━
                        ETHERNET/IP CIP IN CPPPO

                             Perry Kundert
                       ━━━━━━━━━━━━━━━━━━━━━━━━━━


<https://perry.kundert.ca/images/dominion-logo.png>

How an EtherNet/IP CIP request is framed on the wire, how its parts
relate, and where Cpppo parses, routes and answers each part.  For using
Cpppo, see the [README]; this is for understanding what happens
underneath, or for adding your own CIP Objects.

Table of Contents
─────────────────

1. Why CIP is hard to follow
2. The layers of a request
.. 1. On the wire
3. CIP Objects, paths and services
4. How Cpppo handles a request
5. Parsing a request
6. Decisions
7. Adding an Object class with its own services
8. Changes in Cpppo 6.0
9. Glossary


[README] <file:../../README.org>


1 Why CIP is hard to follow
═══════════════════════════

  • *It is layered.* A request to read one tag travels in an EtherNet/IP
    encapsulation, in a Common Packet Format item, often in an
    Unconnected Send, and sometimes in a Multiple Service Packet.  Each
    layer has its own framing, lengths and status codes.
  • *The same bytes mean different things in different places.* Service
    code 0x52 is Unconnected Send to the Connection Manager, but Read
    Tag Fragmented to a Logix tag.  0x4C is Read Tag to a tag, Read
    Template to the Template Object, and Read Additional Status to a
    HART channel.
  • *There are two ways to send a request.* Unconnected requests name
    their target in every request; connected requests go over a
    connection opened earlier (by a Forward Open), which named the
    target once.
  • *Replies say little.* A reply carries the request's service code
    with bit 0x80 set, and a status, but no path: only the requester
    knows what it answers.


2 The layers of a request
═════════════════════════

  An explicit message (a request and its reply, as opposed to cyclic
  Class 1 I/O) travels over TCP port 44818.  Unconnected requests use
  the encapsulation command SendRRData (0x6F); connected requests use
  SendUnitData (0x70).

  ┌────
  │    Unconnected (SendRRData 0x6F)              Connected (SendUnitData 0x70)
  │ +-------------------------------------+    +-------------------------------------+
  │ | Encapsulation header (24 bytes)     |    | Encapsulation header (24 bytes)     |
  │ | command, length, session, context   |    | command, length, session, context   |
  │ +-------------------------------------+    +-------------------------------------+
  │ | Interface handle, timeout           |    | Interface handle, timeout           |
  │ +-------------------------------------+    +-------------------------------------+
  │ | CPF item 0x0000 (Null Address)      |    | CPF item 0x00A1 (Connected Address) |
  │ +-------------------------------------+    | holds the connection ID             |
  │ | CPF item 0x00B2 (Unconnected Data)  |    +-------------------------------------+
  │ | +---------------------------------+ |    | CPF item 0x00B1 (Connected Data)    |
  │ | | Unconnected Send 0x52 to @6/1   | |    | holds a sequence count, then        |
  │ | | (optional), with a route path   | |    | +---------------------------------+ |
  │ | | +-----------------------------+ | |    | | Message Router request          | |
  │ | | | Message Router request      | | |    | | service, path, data             | |
  │ | | | service, path, data         | | |    | |                                 | |
  │ | | +-----------------------------+ | |    | | eg. Multiple Service Packet     | |
  │ | +---------------------------------+ |    | | 0x0A, holding several requests  | |
  │ +-------------------------------------+    | +---------------------------------+ |
  │                                            +-------------------------------------+
  └────

  • *Encapsulation header.* Every EtherNet/IP command: RegisterSession
    (0x65) opens the session whose handle each later command carries;
    ListIdentity (0x63) and ListServices (0x04) need no session.  The
    sender context comes back unchanged in the reply, so a client can
    pair them.
  • *Common Packet Format (CPF).* A list of items: an address item, then
     a data item.
  • *Unconnected Send (0x52).* An envelope addressed to the Connection
    Manager (class 0x06, instance 1), holding the real request and a
    route path (eg. port 1, the backplane, to the controller in slot 0).
    Some devices also accept the request unwrapped.
  • *Connected requests* need a connection first: a Forward Open (0x54,
    or 0x5B Large) is itself an unconnected request to the Connection
    Manager, naming the Object the connection's requests go to (usually
    the Message Router, class 0x02 instance 1).  Its reply holds the
    connection IDs.
  • *Message Router request.* The CIP request proper: a service code,
    the path of the Object it is for, and the service's data.  A
    Multiple Service Packet (0x0A, to the Message Router) carries
    several requests, located by their offsets; each gets its own reply
    in the Multiple Service Packet's reply.
  • *Replies* repeat the layers, but a Message Router reply has no path
    and no Unconnected Send envelope: the service code with bit 0x80
    set, a reserved byte, a general status, any extended status words,
    then the data.


2.1 On the wire
───────────────

  These were captured between Cpppo's client and its simulator (each
  annotated with the Cpppo code that parses it).  An unconnected Read
  Tag of two elements of the tag `Counts', from element 1:

  ┌────
  │    EtherNet/IP encapsulation header  [parser.enip_machine]
  │  0   6f 00                      command 0x006F SendRRData: unconnected
  │  2   2c 00                      length 44: the bytes after this header
  │  4   1f 18 e5 41                session handle, from RegisterSession
  │  8   00 00 00 00                status 0
  │ 12   31 00 00 00 00 00 00 00    sender context, returned in the reply
  │ 20   00 00 00 00                options 0
  │    SendRRData command data  [parser.CIP (send_data)]
  │ 24   00 00 00 00                interface handle 0: CIP
  │ 28   08 00                      timeout
  │    Common Packet Format  [parser.CPF]
  │ 30   02 00                      item count 2
  │ 32   00 00                      item type 0x0000: Null Address
  │ 34   00 00                      item length 0
  │ 36   b2 00                      item type 0x00B2: Unconnected Data
  │ 38   1c 00                      item length 28
  │    Unconnected Send, to the Connection Manager  [parser.unconnected_send]
  │ 40   52                         service 0x52: Unconnected Send
  │ 41   02                         path size 2 words
  │ 42   20 06 24 01                path @6/1: class 0x06 Connection Manager, instance 1
  │ 46   05                         priority and time tick
  │ 47   9d                         timeout ticks
  │ 48   0e 00                      message request size 14 bytes
  │    Message Router request  [Connection_Manager.request; Object.parser]
  │ 50   4c                         service 0x4C: Read Tag (to a Logix tag)
  │ 51   05                         path size 5 words
  │ 52   91 06 43 6f 75 6e 74 73    symbolic segment 0x91, length 6: "Counts"
  │ 60   28 01                      element segment 0x28: element 1
  │ 62   02 00                      data: 2 elements (UINT)
  │    Route path, back in the Unconnected Send  [parser.unconnected_send]
  │ 64   01                         route path size 1 word
  │ 65   00                         reserved
  │ 66   01 00                      port segment: port 1 (backplane), link 0 (slot 0)
  └────
  Its reply:

  ┌────
  │    EtherNet/IP encapsulation header  [parser.enip_machine]
  │  0   6f 00                      command 0x006F SendRRData: unconnected
  │  2   1e 00                      length 30: the bytes after this header
  │  4   1f 18 e5 41                session handle, from RegisterSession
  │  8   00 00 00 00                status 0
  │ 12   31 00 00 00 00 00 00 00    sender context, returned in the reply
  │ 20   00 00 00 00                options 0
  │    SendRRData command data  [parser.CIP (send_data)]
  │ 24   00 00 00 00                interface handle 0: CIP
  │ 28   08 00                      timeout
  │    Common Packet Format  [parser.CPF]
  │ 30   02 00                      item count 2
  │ 32   00 00                      item type 0x0000: Null Address
  │ 34   00 00                      item length 0
  │ 36   b2 00                      item type 0x00B2: Unconnected Data
  │ 38   0e 00                      item length 14
  │    Message Router reply: no Unconnected Send, no path  [Logix.produce]
  │ 40   cc                         service 0xCC: Read Tag reply (0x4C | 0x80)
  │ 41   00                         reserved
  │ 42   00                         general status 0x00: success
  │ 43   00                         extended status size 0 words
  │ 44   c4 00                      data type 0x00C4: DINT
  │ 46   00 00 00 00 00 00 00 00    2 DINTs: Counts[1], Counts[2]
  └────
  Over a connection, two Read Tags in one Multiple Service Packet:

  ┌────
  │    EtherNet/IP encapsulation header  [parser.enip_machine]
  │  0   70 00                      command 0x0070 SendUnitData: connected
  │  2   3c 00                      length 60: the bytes after this header
  │  4   36 06 86 62                session handle, from RegisterSession
  │  8   00 00 00 00                status 0
  │ 12   00 00 00 00 00 00 00 00    sender context, returned in the reply
  │ 20   00 00 00 00                options 0
  │    SendUnitData command data  [parser.CIP (send_data)]
  │ 24   00 00 00 00                interface handle 0: CIP
  │ 28   08 00                      timeout
  │    Common Packet Format  [parser.CPF]
  │ 30   02 00                      item count 2
  │ 32   a1 00                      item type 0x00A1: Connected Address
  │ 34   04 00                      item length 4
  │ 36   49 73 c8 af                connection ID 0xAFC87349, from the Forward Open
  │ 40   b1 00                      item type 0x00B1: Connected Data
  │ 42   28 00                      item length 40
  │ 44   01 00                      sequence count 1 (parser.connection_data)
  │    Message Router request: Multiple Service Packet  [Object.parser (__multiple)]
  │ 46   0a                         service 0x0A: Multiple Service Packet
  │ 47   02                         path size 2 words
  │ 48   20 02 24 01                path @2/1: class 0x02 Message Router, instance 1
  │ 52   02 00                      2 requests
  │ 54   06 00                      offset 6 (from the count)
  │ 56   14 00                      offset 20
  │    Request 1, at offset 6  [state_multiple_service; Object.parser]
  │ 58   4c                         service 0x4C: Read Tag (to a Logix tag)
  │ 59   05                         path size 5 words
  │ 60   91 06 43 6f 75 6e 74 73    symbolic segment 0x91, length 6: "Counts"
  │ 68   28 01                      element segment 0x28: element 1
  │ 70   02 00                      data: 2 elements (UINT)
  │    Request 2, at offset 20  [state_multiple_service; Object.parser]
  │ 72   4c                         service 0x4C: Read Tag (to a Logix tag)
  │ 73   04                         path size 4 words
  │ 74   91 05 53 70 65 65 64 00    symbolic segment 0x91, length 5: "Speed" + pad
  │ 82   01 00                      data: 1 element (UINT)
  └────
  ┌────
  │    EtherNet/IP encapsulation header  [parser.enip_machine]
  │  0   70 00                      command 0x0070 SendUnitData: connected
  │  2   38 00                      length 56: the bytes after this header
  │  4   36 06 86 62                session handle, from RegisterSession
  │  8   00 00 00 00                status 0
  │ 12   00 00 00 00 00 00 00 00    sender context, returned in the reply
  │ 20   00 00 00 00                options 0
  │    SendUnitData command data  [parser.CIP (send_data)]
  │ 24   00 00 00 00                interface handle 0: CIP
  │ 28   08 00                      timeout
  │    Common Packet Format  [parser.CPF]
  │ 30   02 00                      item count 2
  │ 32   a1 00                      item type 0x00A1: Connected Address
  │ 34   04 00                      item length 4
  │ 36   49 73 c8 af                connection ID 0xAFC87349, from the Forward Open
  │ 40   b1 00                      item type 0x00B1: Connected Data
  │ 42   24 00                      item length 36
  │ 44   01 00                      sequence count 1 (parser.connection_data)
  │    Message Router reply: Multiple Service Packet  [Message_Router.produce]
  │ 46   8a                         service 0x8A: Multiple Service Packet reply
  │ 47   00                         reserved
  │ 48   00                         general status 0x00
  │ 49   00                         extended status size 0
  │ 50   02 00                      2 replies
  │ 52   06 00                      offset 6
  │ 54   14 00                      offset 20
  │    Reply 1  [Logix.produce]
  │ 56   cc                         service 0xCC: Read Tag reply
  │ 57   00                         reserved
  │ 58   00                         status 0x00
  │ 59   00                         extended status size 0
  │ 60   c4 00                      data type 0x00C4: DINT
  │ 62   00 00 00 00 00 00 00 00    2 DINTs
  │    Reply 2  [Logix.produce]
  │ 70   cc                         service 0xCC: Read Tag reply
  │ 71   00                         reserved
  │ 72   00                         status 0x00
  │ 73   00                         extended status size 0
  │ 74   ca 00                      data type 0x00CA: REAL
  │ 76   00 00 00 00                1 REAL
  └────


3 CIP Objects, paths and services
═════════════════════════════════

  A CIP device is a set of Objects.  Each is an instance of a class;
  each has numbered attributes (its data) and answers services
  (requests).  Instance 0 of each class is the class itself, which holds
  class-wide attributes and may answer requests about all of its
  instances.

  ┌────
  │ +----------------------+     +-------------------------------------------------+
  │ | Class 0x01 Identity  |---->| Instance 1, with Attributes 1 Vendor ID,        |
  │ +----------------------+     | 2 Device Type, 7 Product Name, ...              |
  │                              +-------------------------------------------------+
  │ 
  │ +----------------------+     +-------------------------------------------------+
  │ | Class 0x02           |---->| Instance 1 answers Multiple Service Packet, and |
  │ | Message Router       |     | on a Logix controller holds the symbolic tags   |
  │ +----------------------+     +-------------------------------------------------+
  │ 
  │ +----------------------+     +-------------------------------------------------+
  │ | Class 0x06           |---->| Instance 1 answers Unconnected Send, Forward    |
  │ | Connection Manager   |     | Open and Forward Close                          |
  │ +----------------------+     +-------------------------------------------------+
  │ 
  │ +----------------------+     +-------------------------------------------------+
  │ | Class 0x6B Symbol    |---->| Instance 0 (the class) lists the tags           |
  │ +----------------------+     +-------------------------------------------------+
  │ 
  │ +----------------------+     +-------------------------------------------------+
  │ | Class 0x6C Template  |---->| Instance 0 (the class) describes each structure |
  │ +----------------------+     +-------------------------------------------------+
  └────

  A request's /path/ (an EPATH) is a sequence of segments, each a byte
  that says what follows:

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   Segment                Bytes                        Cpppo address                          
  ────────────────────────────────────────────────────────────────────────────────────────────
   Class                  0x20 /id/, or 0x21 0 /id16/  `@1' (class 1)                         
   Instance               0x24 /id/, or 0x25 0 /id16/  `@1/1' (instance 1)                    
   Attribute              0x30 /id/, or 0x31 0 /id16/  `@1/1/7' (attribute 7)                 
   Element (array index)  0x28 /i/, 0x29 0 /i16/, …    `Counts[1]'                            
   Symbolic (a tag name)  0x91 /length/ /name/ [pad]   `Counts', `Line.Station[1].State'      
   Port (a route)         /port/ /link/                `--route-path 1/0' (backplane, slot 0) 
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  /Service codes/ fall in ranges (CIP Vol. 1, Appendix A):

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   Codes      Meaning                                                                           
  ──────────────────────────────────────────────────────────────────────────────────────────────
   0x00-0x31  Common services, the same for every class: 0x01 Get_Attributes_All,               
              0x03 Get_Attribute_List, 0x0A Multiple Service Packet, 0x0E Get_Attribute_Single, 
              0x10 Set_Attribute_Single                                                         
   0x32-0x4A  Vendor specific                                                                   
   0x4B-0x63  Object class specific: the meaning depends on the class of the Object addressed   
   0x64-0x7F  Reserved                                                                          
   0x80 set   A reply, to the request with the same code less 0x80                              
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  The object class specific codes are where the same number means
  different things:

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   Code  To a Logix tag (Logix)  To another class                                      
  ─────────────────────────────────────────────────────────────────────────────────────
   0x4B                          HART: Read Dynamic Variables; PCCC: Execute PCCC      
   0x4C  Read Tag                Template: Read Template; HART: Read Additional Status 
   0x4D  Write Tag               HART: Get Device Information                          
   0x4E                          Connection Manager: Forward Close; HART: Init         
   0x52  Read Tag Fragmented     Connection Manager: Unconnected Send                  
   0x53  Write Tag Fragmented                                                          
   0x54                          Connection Manager: Forward Open                      
   0x55                          Symbol: Get_Instance_Attribute_List                   
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


4 How Cpppo handles a request
═════════════════════════════

  Each layer is parsed by a state machine (`automata.py'; see "Basic
  State Machines" in the README), into a `dotdict' of the request's
  fields (eg. `request.read_tag.elements').  Then the request is routed
  to its Object, which turns it into its reply in place, and each layer
  encodes (`produce') its part of the reply on the way back out.

  ┌────
  │         TCP 44818
  │             |
  │             v
  │ +-----------------------------+   main.py enip_srv_tcp
  │ | parser.enip_machine         |   parses the encapsulation header, and holds
  │ +-----------------------------+   the command data as bytes
  │             |
  │             v
  │ +-----------------------------+   logix.py process
  │ | UCMM.parser (parser.CIP)    |   sets up the Objects and Tags, then parses the
  │ +-----------------------------+   command data (send_data), the CPF items, and
  │             |                     any Unconnected Send (its request as bytes)
  │             v
  │ +-----------------------------+   ucmm.py UCMM.request
  │ | UCMM.request                |   handles sessions and List commands, and forwards
  │ +-----------------------------+   a route path to another device
  │             |
  │             |  an Unconnected Send's request, or a connected request
  │             v
  │ +-----------------------------+   device.py Connection_Manager.request
  │ | Connection_Manager.request  |   answers Forward Open and Close, finds the target
  │ +-----------------------------+   Object (see below), whose parser parses the request
  │             |
  │             v
  │ +-----------------------------+   device.py Message_Router.request, Logix.request
  │ | Message Router (eg. Logix)  |   parses each request in a Multiple Service Packet,
  │ | .request                    |   and routes each request to its Object
  │ +-----------------------------+
  │             |
  │             v
  │ +-----------------------------+   device.py Object.request (common services), and
  │ | The Object's .request       |   Logix, Symbol and Template (taglist.py) .request,
  │ +-----------------------------+   turn the request into its reply and its bytes
  └────

  • *The target.* A connected request goes to the Object its connection
    names (usually the Message Router).  An unconnected request is
    parsed as far as its service code and path
    (`Connection_Manager.parser_service_path'), and goes to the Object
    its path routes to; if the path doesn't resolve (eg. an unknown
    tag), to the Message Router, which answers it with status 0x05 (Path
    destination unknown), as it does a connected request.
  • *Routing* (`device.lookup_routed'): first, a class may answer some
    services for its instances (`Object.class_routed', eg. the Symbol
    class's 0x55 for every tag), or for those that don't exist as
    Objects (`Object.class_routed_virtual', eg. the Template class's
    Read Template for each structure type); see `lookup_class_routed'.
    Otherwise the path is resolved (`device.resolve'): a symbolic tag
    through the symbol table to its class, instance and attribute, or
    the numeric segments directly; then the Object is looked up in the
    directory (`device.lookup').
  • *Tags* are attributes of Objects.  A Logix simulator's tags are
    attributes of the Message Router, unless placed elsewhere
    (eg. `Placed@0x6C/5/1=INT'), when `logix.setup_tag' creates the
    Object, of a class derived from the Message Router's (so it
    understands Read Tag).
  • *A Multiple Service Packet's requests* can only be parsed after the
    packet itself, by the same (locked) parser;
    `device.state_multiple_service' schedules that as a closure to run
    when the parser is released (`automata.dfa_post').


5 Parsing a request
═══════════════════

  One parser, `Object.parser', parses every request to any Object (the
  Connection Manager has its own, since its 0x52 and 0x4E are
  Unconnected Send and Forward Close).  It begins with the service code,
  and continues with the grammar registered for it:

  ┌────
  │                  +--> 0x01  path                  Get_Attributes_All
  │                  |
  │                  +--> 0x0E  path                  Get_Attribute_Single
  │                  |
  │ service code ----+--> 0x0A  path, count, offsets  Multiple Service Packet
  │                  |
  │                  |                    +--> Template     offset, count    Read Template
  │                  |                    |
  │                  +--> 0x4C  path ---->+--> Your class   its own data
  │                                       |
  │                                       +--> (default)    elements         Read Tag (Logix)
  └────

  • *Common services* register a whole machine (service code, path and
    data) with `Object.register_service_parser'.  So do replies, which
    have no path.
  • *Object class specific services* register only their data, for their
    class, with `register_specific_service_parser'.  The shared machine
    for the code parses the service code and path, then
    `device.specific_service' routes the path (`lookup_routed') and
    continues with the data grammar registered by the most specific
    class of that Object, in its Python class hierarchy (so a subclass
    inherits its base's).  If the path routes to no Object of such a
    class (eg. an unknown tag), it uses the default: Logix's tag
    services.  A code with only one grammar is parsed without routing.
  • Because the choice is made inside the parser, it works wherever a
    request is parsed: the Connection Manager's unconnected and
    connected requests, and each request in a Multiple Service Packet.


6 Decisions
═══════════

  • *Requests are parsed completely before they are processed*, so a
    malformed request fails as a whole, and the parsed `dotdict' can be
    logged and tested on its own.
  • *A specific service's grammar is chosen after its path, inside the
    parser*, not by routing at each of the three places requests are
    parsed.  The path always precedes the data, and the Multiple Service
    Packet's deferred, locked parsing stays as it is.
  • *By the Object's Python class, not its CIP class number.* Tags may
    live at any class number, in Objects derived from the Message
    Router's class, and must keep its Read Tag; the HART module has a
    Logix-derived class (`HART_Data') beside its own.
  • *Logix's tag services are the default* for a request that routes to
    no Object with a grammar of its own, so a request for an unknown tag
    still parses, and is answered with an error status.
  • *Replies are parsed by one dialect* (`device.dialect', usually
    Logix), since they carry no path.  The client pairs each reply with
    its request, so a reply's grammar could follow its request's class
    when a client needs it (eg. reading Templates).


7 Adding an Object class with its own services
══════════════════════════════════════════════

  A class registers the data of its specific services, and handles them
  in `request'; it answers any service it doesn't recognize through its
  base class.  For example (from `specific_service_test.py'), a class
  whose 0x4C takes a USINT channel number:

  ┌────
  │ from cpppo.server.enip import device, parser
  │ 
  │ class Gauge( device.Object ):
  │     class_id			= 0x370		# A vendor specific class
  │     RD_RDG_CTX			= "read_reading"
  │ 
  │     def request( self, data, addr=None ):
  │         if self.RD_RDG_CTX not in data:
  │             return super( Gauge, self ).request( data, addr=addr )
  │         data.service	       |= 0x80		# The request becomes its reply
  │         data.status		= 0x00
  │         data.input		= bytearray( ... )	# The reply's bytes
  │         return True
  │ 
  │ Gauge.register_specific_service_parser(
  │     number=0x4C, name="Read Reading", short=Gauge.RD_RDG_CTX,
  │     machine=parser.USINT( 'channel', context=Gauge.RD_RDG_CTX, extension='.channel',
  │                           terminal=True ))
  └────
  A request with service code 0x4C to any `Gauge' instance
  (eg. `@0x370/1') is now parsed into `.read_reading.channel', alongside
  Read Tags to tags and Read Templates to the Template Object, even
  within one Multiple Service Packet.


8 Changes in Cpppo 6.0
══════════════════════

  Cpppo 6.0 changes how CIP Objects register the requests they parse.
  If you have written your own Object classes, or code that reaches into
  Cpppo's parsers:

  • *Object class specific services* (codes 0x4B-0x63) are registered by
    the class they belong to, with `register_specific_service_parser',
    and a machine for only the data after the path.  Several classes may
    register the same code.  `register_service_parser' is unchanged, for
    common services, replies, and codes no other class registers; it
    still refuses a code registered twice.
  • *The Logix, HART, Symbol and Template request grammars* are
    registered this way, and parse only their data.  Code that replaced
    entries in the shared parser to give a code another meaning (eg.
    0x4B for Execute PCCC) should register its own class's grammar
    instead.
  • *Service names.* `Object.service[0x4C]' names a shared code's
    default service (Read Tag); a class's `service_name( code )' names
    it as that class parses it (eg. Read Template).
  • *`Logix.produce' and `HART.produce'* recognize a request by its
    contents (eg. `.read_tag'), not by its service code alone, so a
    generic Service Code request with code 0x4C is produced as one.
  • *An unconnected request for an unknown tag* is answered with CIP
    status 0x05 (Path destination unknown), as a connected one is,
    instead of failing its SendRRData with encapsulation status 0x08.
  • *`device.lookup_routed( path, service )'* finds the Object a request
    goes to, as the Message Router, the Connection Manager and the
    parser do.


9 Glossary
══════════

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   Term                 Meaning                                                                  
  ───────────────────────────────────────────────────────────────────────────────────────────────
   Originator, Target   The side that opens a connection (eg. a PLC or HMI), and the other side  
   Scanner, Adapter     The originator and target of Class 1 (cyclic I/O) connections            
   Explicit messaging   Requests and replies (this document): unconnected, or Class 3 connected  
   Implicit messaging   Class 1 cyclic I/O over UDP 2222 (see `class1.py'), no requests          
   UCMM                 Unconnected Message Manager: handles unconnected requests                
   CPF                  Common Packet Format: the address and data items of a command            
   EPATH                A request's path: class, instance, attribute, element, symbolic segments 
   Forward Open, Close  Connection Manager services that open and close a connection             
   Message Router       Class 0x02: delivers each request to its Object; Multiple Service Packet 
   Dialect              The Message Router class whose grammar a client parses replies with      
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
