# 来源
Modbus TCP：结构非常简单，完全固定。
DNP3：字段结构在 IEEE 1815-2012 标准中有完整定义，分 Data Link Layer、Transport Layer、Application Layer 三层，每层字段边界明确。
S7comm：基于 ISO 8073（COTP）+ S7 应用层，西门子有部分公开文档，更详细的来自 Wireshark 的 s7comm 插件源码（epan/dissectors/packet-s7comm.c），无官方文档，逆向来源为 Thomas Wiens 的 Wireshark dissector + Gyorgy Miru 的文档 + Snap7 库。
S7comm Plus：字段结构部分来自逆向工程结果，主要参考来源是 Thomas Wiens 的研究和 Wireshark 插件代码（packet-s7commp.c），S7-1200 V4.0+ 有加密，字段结构有限制。

# 验证状态
本文档已与 ground_truth.py 和 dataset/ 中的 pcap 文件进行三源交叉验证（GT × Spec × pcap 原始字节）。
已修正的 Spec 描述错误或不完整项：
  - S7comm_plus PDU Type 编号：0x02=DataFW1.5，0x03=Data（原 spec 编号相反）
  - S7comm_plus Data Length offset：存在两种值（15 或 11），取决于是否含 Integrity Part
  - S7comm_plus Version/Flag byte [11]：非全局静态，PDU=0x01/0x02 有两种值
  - CIP_PCCC Timeout：实测5种值，非 spec 描述的固定2种
  - CIP_PCCC CPF Item1 Type/Length：mode-dependent，非静态字段
  - Omron_FINS GCT：命令帧=2，应答帧=7，非固定单值
  - Omron_FINS DA1/SA1：请求/响应地址互换已在 pcap 中逐条确认
  - Omron_FINS MRC+SRC 组合：更新为 pcap 实测出现的组合及频次

# 杂包过滤（2026-05-27 全量 pcap 分析，已写入 pcap_loader.py）

对全量 pcap 文件中非应用层有效载荷的"杂包"进行了识别和过滤：

| 协议 | 杂包类型 | 过滤条件 | 过滤数量 | L_min 变化 |
|------|---------|---------|---------|-----------|
| DNP3 | DL-only ACK帧（无App层）+ 混入的HTTP/TLS/JSON流量 | 起始字节 != 0x0564 OR DL_len <= 5 | 553/1781 帧 | 10→15 |
| S7comm_plus | COTP连接请求帧（非DT Data帧）| COTP PDU type != 0xF0 OR S7+魔数 != 0x72 | 1250/4950 帧 | 不变(27) |
| Omron_FINS | FINS/TCP握手帧（节点地址协商）| Command != 0x00000002 | 259/3440 帧 | 20,24→28 |
| Modbus | 无 | — | 0 | 不变(9) |
| S7comm | 无 | — | 0 | 不变(20) |
| CIP_PCCC | 非CIP命令帧 | EIP cmd not in {0x6F,0x70} | 64/15098 帧 | 不变(54) |

**注意**：CIP_PCCC 中存在 len=54/56 的合法响应帧（CIP_svc=0xCB/0xCE，即 ExecutePCCC 和 ReadAttr 的应答），这些是有效的应用层报文，L_min=54 正确（非 58）。

# MT/FC 分析（2026-05-27 过滤后全量数据）

基于框架定义：协议仅有一种控制维度 → FC；同时有两种独立控制维度 → 高F值维度=MT，其余=FC。

| 协议 | 控制字段 | 值分布 | ANOVA_F | 判定 |
|------|---------|--------|---------|------|
| Modbus | byte[7] FC | 20种值 | 50.2 | **FC only**（唯一控制维度） |
| DNP3 | byte[3] DL_Ctrl | {0x44,0xC4}（仅DIR位不同） | 11.2 | **MT**（req vs resp方向标志） |
| DNP3 | byte[12] App_FC | 23种操作码 | 3.8 | **FC**（具体操作类型） |
| S7comm | byte[8] ROSCTR | {0x01,0x03,0x07} | 17.2 | **MT**（唯一控制维度，Job/AckData/Userdata） |
| S7comm_plus | byte[8] PDU_type | {0x01,0x02,0x03,0xFE} | 7.0 | **MT**（唯一控制维度） |
| CIP_PCCC | byte[0:2] EIP_Cmd | {0x6F,0x70} | 6041.2 | **MT**（顶层路由，决定connected/unconnected模式；真正的FC即PCCC FNC在byte[44+]，超出L_min） |
| Omron_FINS | byte[16] ICF | {0x80,0xC0} | 21.7 | **MT**（独立的req/resp方向标志） |
| Omron_FINS | byte[26] MRC | 9种主命令码 | 22.1 | **FC**（与SRC共同构成命令对） |
| Omron_FINS | byte[27] SRC | 13种子命令码 | 48.6 | **FC**（与MRC共同构成命令对） |

DNP3 的 DL_Ctrl（byte[3]）在过滤后全量数据中仅有 2 种值：
- 0x44（DL_FC=4, PRM=1, DIR=0）= 从站→主站方向（应答帧）
- 0xC4（DL_FC=4, PRM=1, DIR=1）= 主站→从站方向（请求帧）
两者 App_FC 值域完全不同（0x44仅出现{0x81=0xC0的响应位, 0x83}，0xC4出现全部操作码），是独立控制维度。

---
## Modbus TCP
[MBAP Header: 7 bytes]
  - Transaction ID: 2 bytes
  - Protocol ID:    2 bytes (always 0x0000)
  - Length:         2 bytes
  - Unit ID:        1 byte
[PDU]
  - Function Code:  1 byte
  - Data:           variable
  
##DNP3
[Data Link Layer Frame] -- IEEE 1815, 基于 FT3 帧格式
  固定头部（10 bytes，含 Header CRC）:
  - Start Bytes:        2 bytes  (固定 0x0564)
  - Length:             1 byte   (后续字节数，不含 Start 和 Length 本身，也不含 CRC)
  - Control:            1 byte   (方向位 DIR, Primary/Secondary 标志, 功能码)
    * bit7: DIR (1=主站发, 0=从站发)
    * bit6: PRM (1=Primary帧, 0=Secondary帧)
    * bit5: FCB (帧计数位, 用于去重)
    * bit4: FCV (帧计数有效位)
    * bit3-0: FC (链路层功能码, e.g. 0x3=Reset Link, 0x4=Test Link, 0xB=User Data)
  - Destination Address: 2 bytes  (目标设备地址, Little-Endian)
  - Source Address:      2 bytes  (源设备地址, Little-Endian)
  - Header CRC:          2 bytes  (对上述 8 bytes 的 CRC16, 多项式 0x3D65)

  数据块（每块 18 bytes = 16 bytes data + 2 bytes CRC，最后一块可不足 16 bytes）:
  - Data Block[0..N]:   16 bytes  (用户数据)
  - Block CRC:           2 bytes  (对该块的 CRC16)

[Transport Layer Header] -- 1 byte，附在数据块载荷的最前面
  - bit7: FIR  (First fragment, 1=此帧是第一个分片)
  - bit6: FIN  (Final fragment, 1=此帧是最后一个分片)
  - bit5-0: SEQ (6位序列号, 0-63 循环)

[Application Layer PDU (APDU)] -- 位于 Transport Layer 之后的载荷
  请求帧 (来自 Master):
  - Application Control: 1 byte
    * bit7: FIR  (同上)
    * bit6: FIN  (同上)
    * bit5: CON  (1=需要确认)
    * bit4: UNS  (1=未经请求的响应)
    * bit3-0: SEQ (4位序列号)
  - Function Code:       1 byte   (e.g. 0x01=READ, 0x02=WRITE, 0x81=RESPONSE)
  - Data Objects (ASDU): variable (Object Header + Object Data 的序列)
    每个 Object Header:
    - Group:    1 byte  (对象组, e.g. 1=Binary Input, 30=Analog Input)
    - Variation: 1 byte (变体, e.g. Group1 Var1=不带时间戳的单点)
    - Qualifier: 1 byte (限定符, 指示数据范围和格式)
    - Range:    variable (根据 Qualifier 决定)
    - Data:     variable

  响应帧 (来自 Outstation) 在 Function Code 之后多出:
  - IIN (Internal Indications): 2 bytes (16个状态位，指示设备内部状态)
    * bit15: Device Restart
    * bit14: Device Trouble
    * bit13: Local Control
    * bit12: Need Time
    * bit11: Class 3 Events Available
    * bit10: Class 2 Events Available
    * bit9:  Class 1 Events Available
    * bit8:  Broadcast Message Received
    * bit7-0: 各种错误状态标志
	
	
##S7comm
[TPKT Header] -- RFC 1006，4 bytes
  - Version:        1 byte  (固定 0x03)
  - Reserved:       1 byte  (固定 0x00)
  - Packet Length:  2 bytes (整个 TPKT 包的总长度，含本头, Big-Endian)

[COTP Header] -- ISO 8073 / RFC 905
  连接请求/确认阶段 (Connection Request CR / Connection Confirm CC):
  - Length:         1 byte  (后续头部字节数，不含本字节)
  - PDU Type:       1 byte  (0x0E=CR Connection Request, 0x0D=CC Connection Confirm)
  - Destination Ref: 2 bytes
  - Source Ref:     2 bytes
  - Class/Option:   1 byte
  - Parameters:     variable (含 TSAP 等协商参数)

  数据传输阶段 (Data DT):
  - Length:         1 byte  (固定 0x02，后续 2 bytes)
  - PDU Type:       1 byte  (固定 0x0F = DT Data)
  - TPDU Number:    1 byte  (bit7=EOT End of Transmission, bit6-0=序列号，通常 0x80)

[S7comm Header] -- 10 bytes (Ack-Data 时 12 bytes)
  - Protocol ID:    1 byte  (固定 0x32，S7comm 协议标识)
  - Message Type:   1 byte  (ROSCTR，消息大类)
      0x01 = Job Request      (主站发，读写变量、下载块、启停PLC等)
      0x02 = Ack              (从站发，无数据的简单确认，罕见)
      0x03 = Ack-Data         (从站发，含数据的确认，对 Job 的响应)
      0x07 = Userdata         (扩展功能：SZL读、时钟设置、周期读、编程调试)
  - Reserved:       2 bytes  (固定 0x0000)
  - PDU Reference:  2 bytes  (主站生成，每次请求递增，用于匹配请求和响应, Little-Endian)
  - Parameter Length: 2 bytes (Parameter 字段长度, Big-Endian)
  - Data Length:    2 bytes  (Data 字段长度, Big-Endian)
  --- 仅 Ack-Data (0x03) 时追加 ---
  - Error Class:    1 byte  (0x00=无错误, 0x81=应用层错误, 0x82=对象错误, ...)
  - Error Code:     1 byte  (错误详细码)

[S7comm Parameter] -- 长度由 Header.Parameter Length 决定，首字节始终是 Function Code
  Function Code (Job/Ack-Data):
      0xF0 = Setup Communication  (协商 PDU 大小和并发队列，每次连接首条消息)
      0x04 = Read Variable
      0x05 = Write Variable
      0x1A = Request Download
      0x1B = Download Block
      0x1C = Download Ended
      0x1D = Start Upload
      0x1E = Upload Block
      0x1F = End Upload
      0x28 = PLC Control
      0x29 = PLC Stop

  以 Setup Communication (0xF0) 为例：
  - Function Code:  1 byte  (0xF0)
  - Reserved:       1 byte  (0x00)
  - Max AmQ Calling: 2 bytes (主站支持的最大并发请求数, Big-Endian)
  - Max AmQ Called: 2 bytes (从站支持的最大并发请求数, Big-Endian)
  - PDU Length:     2 bytes (协商的最大 PDU 长度，典型值 240 或 480, Big-Endian)

  以 Read Variable (0x04) Parameter 为例：
  - Function Code:  1 byte  (0x04)
  - Item Count:     1 byte  (请求变量项数量)
  - Request Item[0..N]:  每项 12 bytes (any-type 寻址)
    * Var Spec:     1 byte  (固定 0x12 = Variable Specification)
    * Addr Len:     1 byte  (后续地址字段长度，固定 0x0A)
    * Syntax ID:    1 byte  (0x10 = any-type, 0xB0 = db-type, 0x00 = symbolic)
    * Transport Size: 1 byte (变量类型: 0x01=BIT, 0x02=BYTE, 0x04=WORD, 0x06=DWORD, 0x08=REAL)
    * Count:        2 bytes (数组长度，单个变量填 1, Big-Endian)
    * DB Number:    2 bytes (DB编号，非DB区填 0, Big-Endian)
    * Area:         1 byte  (内存区: 0x81=I输入, 0x82=Q输出, 0x83=M标志, 0x84=DB, 0x85=DI, 0x1C=计数器, 0x1D=定时器)
    * Byte Address: 3 bytes (位地址，按位计算的偏移，Big-Endian, e.g. DB1.DBX40.3 → 0x000143)

[S7comm Data] -- 长度由 Header.Data Length 决定
  Read Response Data Item[0..N]:
  - Error Code:     1 byte  (0xFF=成功, 0x0A=对象不存在)
  - Transport Size: 1 byte  (0x04=BYTE字节流, 0x03=BIT位流, 0x07=OCTET_STRING)
  - Data Length:    2 bytes (数据字节数 × 8 当 Transport Size=BIT/BYTE 时，单位是 bit, Big-Endian)
  - Data:           variable
  - [Padding]:      0/1 byte (若 Data Length 为奇数且后面还有 Data Item，则补 0x00)
  
  
##S7comm Plus
[TPKT Header] -- 同 S7comm，4 bytes，RFC 1006
[COTP Header] -- 同 S7comm，连接阶段多字节，数据传输阶段 3 bytes

[S7comm Plus 帧] -- 来源：packet-s7commp.c (Thomas Wiens)
  Header (固定 4 bytes):
  - Protocol ID:    1 byte  (固定 0x72，区别于 S7comm 的 0x32)
  - PDU Type:       1 byte
      0x01 = Connect      (连接建立)
      0x02 = DataFW1.5    (老版本 FW 1.5 的数据帧)
      0x03 = Data         (数据传输，主要功能帧)
      0xFF = Keep Alive   (心跳保活)
  - Data Length:    2 bytes (后续数据字段长度，不含 Header 和 Trailer, Big-Endian)
                    实测 offset 分布：不含 Integrity Part 时 field = msg_len - 15（283/300）；
                    含 Integrity Part（+4字节 ID + 16字节 HMAC）时 field = msg_len - 11（17/300）

  Version/Flag: 1 byte  (紧接 Data Length 之后，字节偏移 11)
      PDU=0x01 (Connect):   {0x31, 0x32} (两种值，非单一常数)
      PDU=0x02 (DataFW1.5): {0x31, 0x32} (两种值，非单一常数)
      PDU=0x03 (Data):      0x20 (单一常数)
      PDU=0xFF (KeepAlive): 0x00
      注：此字节在不同 PDU Type 的子组内近似常数，但跨 PDU Type 取值不同，不是全局静态字段。
  ┌─ [Integrity Part] -- 仅 S7-1200 V4.0+ / S7-1500 存在 (加密保护)
  │   - Integrity ID:    4 bytes  (固定标识)
  │   - Integrity Value: 16 bytes (HMAC，基于 Session ID 计算)
  │  （不带加密的低版本无此部分）
  ├─ [D_Header / Opcode Header]
  │   - Opcode/Subopcode: variable (决定后续 Data 语义)
  │       0x31 = Request   (客户端到 PLC 的请求)
  │       0x32 = Response  (PLC 的响应)
  │       0x33 = Push      (PLC 主动推送，如事件通知)
  │   - Sequence Number: 4 bytes  (序列号，请求响应配对)
  │   - Session ID:      4 bytes  (连接建立时协商，防重放攻击关键字段)
  │   - Function Code:   2 bytes  (具体操作码)
  │       0x04CA = CreateObject  (创建对象，如建立变量读取订阅)
  │       0x04D2 = DeleteObject  (删除对象)
  │       0x04F2 = GetVarSubstr  (读取变量)
  │       0x0542 = SetVariable   (写变量)
  │       0x0586 = GetLink       (建立数据链接)
  │       0x0588 = SetLink       (设置数据链接)
  └─ [Data Body]
      variable，结构取决于 Function Code，
      使用 TLV (Type-Length-Value) 风格编码

  Trailer (固定 4 bytes，结构与 Header 相同):
  - Protocol ID:    1 byte  (固定 0x72)
  - PDU Type:       1 byte  (与 Header 中一致)
  - Data Length:    2 bytes (固定 0x0000，trailer 的标志)
  
--对于 S7comm Plus，ground truth 仅覆盖可被 Wireshark s7comm-plus 解析器正确识别的字段，加密区域不纳入字段边界评估


##CIP PCCC
#EtherNet/IP (CIP) over TCP，承载 PCCC 命令，是 Allen-Bradley（Rockwell）PLC 的典型通信协议栈，共四层嵌套
###协议栈层次
TCP (port 44818)
└── EtherNet/IP Encapsulation Header (24 bytes)
    └── SendRRData (0x6F) / SendUnitData (0x70) specific header (6 bytes)
        └── Common Packet Format (CPF) Items
            ├── [Address Item]  (Null 或 Connected Address)
            └── [Data Item]     (Unconnected 或 Connected Data)
                └── CIP Message
                    └── Execute_PCCC Service (0x4B / 0xCB)
                        └── PCCC Message (CMD + STS + TNS + FNC + Data)
						
###Layer 1：EtherNet/IP Encapsulation Header（24 bytes，固定）
[EIP Encapsulation Header: 24 bytes]
  - Command:         2 bytes  (Little-Endian)
                       0x0065 = RegisterSession
                       0x0066 = UnRegisterSession
                       0x006F = SendRRData   (非连接消息，用于 Forward_Open / DiagStatus)
                       0x0070 = SendUnitData (连接消息，用于 Execute_PCCC)
  - Length:          2 bytes  (后续数据长度，不含本 Header，LE)
  - Session Handle:  4 bytes  (由服务端在 RegisterSession 应答时分配，LE)
  - Status:          4 bytes  (0x00000000 = success；仅在 Reply 中有意义)
  - Sender Context:  8 bytes  (发起方自定义，服务端原样回传)
  - Options:         4 bytes  (固定 0x00000000)
  
###Layer 2：命令特定头部（6 bytes），紧接 EIP Header 之后，SendRRData 和 SendUnitData 均使用相同结构
[Command-Specific Header: 6 bytes]
  - Interface Handle: 4 bytes (固定 0x00000000 = CIP 接口，LE)
  - Timeout:          2 bytes (超时秒数，LE；
                                实测值：{0x0000, 0x0001, 0x000A, 0x0014, 0x0400}，非固定值，GT 标为 data)
								
###Layer 3：Common Packet Format (CPF)，紧接命令特定头部
[CPF Header]
  - Item Count:  2 bytes (固定 0x0002，两个 Item，LE)

[CPF Item Structure] × Item Count，每个 Item：
  - Item Type ID: 2 bytes (LE)
      0x0000 = Null Address Item          (Address Item for unconnected msg)
      0x00A1 = Connected Address Item     (Address Item for connected msg)
      0x00B2 = Unconnected Data Item      (Data Item for SendRRData)
      0x00B1 = Connected Data Item        (Data Item for SendUnitData)
  - Item Length:  2 bytes (该 Item Data 字段的字节数，LE)
  - Item Data:    variable

两种组合分别对应两种消息模式（GT 字段标注基于此模式划分）：

  模式A: SendRRData (0x6F) -- 用于 Forward_Open、DiagStatus、Forward_Close
    Item 1: Type=0x0000 (Null Address),      Length=0x0000, Data=（无）
    → GT [32:34] = data（值 0x0000），[34:36] = data（值 0x0000）
    Item 2: Type=0x00B2 (Unconnected Data),  Length=N,      Data=CIP Message

  模式B: SendUnitData (0x70) -- 用于 Execute_PCCC（已建立连接后）
    Item 1: Type=0x00A1 (Connected Address), Length=0x0004,
    → GT [32:34] = data（值 0x00A1），[34:36] = data（值 0x0004）
            Data: Connection ID (4 bytes, LE) -- Forward_Open Reply 中的 T->O CID
    Item 2: Type=0x00B1 (Connected Data),    Length=N,
            Data: [Sequence Count: 2 bytes, LE 滚动计数器] + CIP Message
			
###Layer 4A：CIP Message — Forward_Open（建立连接，在 Unconnected Data Item 中）
[CIP Forward_Open Request]
  - Service:           1 byte  (0x54 = Forward_Open)
  - Request Path Size: 1 byte  (以 Word=2bytes 为单位，固定 0x02)
  - Request Path:      4 bytes (固定 0x20 0x06 0x24 0x01 = Class 6 Inst 1, Connection Manager)
  [Forward_Open Parameters: 36 bytes]
  - Priority/Tick:     1 byte  (优先级 + tick time)
  - Connection Timeout:1 byte  (timeout multiplier)
  - Reserved:          2 bytes (0x0000)
  - OT_Connection_ID:  4 bytes (O→T 连接ID，客户端选定，LE)
  - TO_Connection_ID:  4 bytes (T→O 连接ID，客户端选定，LE)
  - Connection Serial: 2 bytes (客户端连接序号，LE)
  - Vendor ID:         2 bytes (发起方厂商ID，LE)
  - Originator Serial: 4 bytes (发起方设备序号，LE)
  - Conn Timeout Mult: 1 byte  (连接超时乘数)
  - Reserved:          3 bytes (0x000000)
  - OT_RPI:            4 bytes (O→T 请求包间隔，微秒，LE)
  - OT_Conn_Params:    2 bytes (O→T 网络连接参数，LE)
  - TO_RPI:            4 bytes (T→O 请求包间隔，微秒，LE)
  - TO_Conn_Params:    2 bytes (T→O 网络连接参数，LE)
  - Transport Class:   1 byte  (传输类/触发类型，0x20=Class0 Cyclic)
  - Conn Path Size:    1 byte  (以 Word 为单位)
  - Connection Path:   variable (到目标对象的路径)

[CIP Forward_Open Reply]
  - Service:           1 byte  (0xD4 = Forward_Open Reply)
  - Reserved:          1 byte  (0x00)
  - General Status:    1 byte  (0x00 = success)
  - Add Status Size:   1 byte  (附加状态字数，通常 0x00)
  [Reply Data]
  - OT_Connection_ID:  4 bytes (服务端确认的 O→T CID，LE)
  - TO_Connection_ID:  4 bytes (服务端分配的 T→O CID，LE) ← 后续 SendUnitData 用此值
  - Connection Serial: 2 bytes
  - Vendor ID:         2 bytes
  - Originator Serial: 4 bytes
  - OT_API:            4 bytes (O→T 实际包间隔，LE)
  - TO_API:            4 bytes (T→O 实际包间隔，LE)
  - Reserved:          2 bytes (0x0000)
  
###Layer 4B：CIP Message — Execute_PCCC（主体消息），Request（在 Connected Data Item 中，前置 2 bytes Sequence Count）
[CIP Execute_PCCC Request]
  - Service:           1 byte  (0x4B = Execute_PCCC)
  - Request Path Size: 1 byte  (固定 0x02)
  - Request Path:      4 bytes (固定 0x20 0x67 0x24 0x01 = Class 0x67 PCCC Inst 1)
  [Execute_PCCC Request Data]
  - Requestor ID Len:  1 byte  (固定 0x07 = 7 bytes)
  - Vendor ID:         2 bytes (LE，如 0x004D = Rockwell)
  - Serial Number:     4 bytes (设备序号，LE)
  - Reserved:          1 byte  (通常 0x0F 或 0x06，与 PCCC CMD 相关)
  [PCCC Message]
  - CMD:               1 byte  ← 关键字段，决定消息类型
      0x00 = (此流量中 CMD 字段位于 req_id 之后，实测均为 0x00，FNC 是真正的分类字段)
      0x0F = PLC-5 Typed Command (通过 FNC 进一步区分)
      0x06 = Diagnostic Status
  - STS:               1 byte  (请求中为序号/计数器；应答中为错误码)
  - TNS:               2 bytes (Transaction Number，请求响应配对，LE，每次请求递增)
  - FNC:               1 byte  ← 真正决定具体操作的字段（CMD=0x0F 时）
      -- 连接管理 --
      0x2C = Get_Member (读取成员/资源信息，如程序名)
      0x4E = Init_Download_Stream
      0x4A = Init_Upload_Stream
      -- 上传 Upload --
      0x04 = FileWrite (上传/下载时的数据块传输)
      0x14 = UploadBegin
      0x0A = UploadDuring
      0x18 = UploadEnd
      -- 下载 Download --
      0x02 = BitWrite / BeginDownload
      0x08 = DownloadDuring
      0x40 = DownloadEnd / EndDownload
      0x50 = WriteEEPROM (写入 EEPROM)
      -- 在线监控 --
      0xFF = ReadSFCForce / ForceRead (读当前 I/O 及强制状态，高频轮询)
      0x00 = WordRangeRead (结合地址参数读字数据)
      0x20 = WriteSFCForce / ForceWrite (写强制值)
      -- 处理器控制 --
      0x01 = WordRangeWrite
      0x03 = DiagStatus (GetMemberStatus，通过 CMD=0x06 触发)
      0x06 = Echo
      0x34 = ResetProcessor / ClearMemory
      0x38 = ChangeCPUMode
      -- 其他 --
      0x0C = Read (通用读)
      0x1A = Write (通用写)
      0x1C = Read Tag
      0x22 = Write Tag
      0x10 = Read_Block
      0x16 = Write_Block
      0x24 = Init
      0x3C = InitMemory
      0x3E = ReadDiagStatus
      0x48 = SetMember
  - FNC Data:          variable (依据 FNC 变化)

[CIP Execute_PCCC Reply]
  - Service:           1 byte  (0xCB = Execute_PCCC Reply)
  - Reserved:          1 byte  (0x00)
  - General Status:    1 byte  (0x00 = CIP 层成功)
  - Add Status Size:   1 byte  (0x00)
  [Execute_PCCC Reply Data]
  - Requestor ID Len:  1 byte  (0x07)
  - Vendor ID:         2 bytes
  - Serial Number:     4 bytes
  - Reserved:          1 byte  (0x4F 在应答中)
  [PCCC Reply Body]
  - CMD:               1 byte  (与请求对应)
  - STS:               1 byte  (0x00 = 成功；非零 = PCCC 层错误码)
  - TNS:               2 bytes (与请求 TNS 对应，LE)
  - Reply Data:        variable (依据 CMD+FNC 变化)
  
---真正起消息分类作用的是 FNC 字段，这与 AB 的私有 PCCC 扩展实现有关，做 ground truth 标注时应以 FNC 值作为消息类型标签。

##Omron_FINS
[FINS/TCP Wrapper Header: 16 bytes]  -- 仅 TCP 模式特有，来源：Omron FINS TCP官方规范
  - Magic:        4 bytes  (ASCII "FINS"，即 0x46 0x49 0x4E 0x53，固定)
  - Length:       4 bytes  (后续数据的字节数，不含本 Header，Big-Endian)
  - Command:      4 bytes  (FINS/TCP 连接层命令，Big-Endian)
                    0x00000000 = 客户端→服务端：节点地址请求（连接建立阶段）
                    0x00000001 = 服务端→客户端：节点地址响应（分配SA1节点号）
                    0x00000002 = FINS 帧传输（正常的请求/响应通信）
                    0x00000003 = 错误响应
  - Error Code:   4 bytes  (0x00000000 = 无错误，Big-Endian；
                             仅 Command=0x00000003 时非零)

  -- 节点地址请求（Command=0x00000000，客户端发，Length=0x0C）--
  [Node Address Request Data: 12 bytes]
    - Reserved:   4 bytes  (0x00000000，FINS/TCP 客户端 IP)
    - Client Node: 4 bytes (客户端希望使用的 FINS 节点号，通常 0x00000000=自动分配)
    - Server Node: 4 bytes (目标服务端 FINS 节点号，通常 0x00000000=自动)

  -- 节点地址响应（Command=0x00000001，服务端发，Length=0x10）--
  [Node Address Response Data: 16 bytes]
    - Reserved:   4 bytes  (0x00000000)
    - Client Node: 4 bytes (服务端分配给客户端的 FINS 节点号，Big-Endian)
    - Server Node: 4 bytes (服务端自己的 FINS 节点号，Big-Endian；实测为 0x000000FD=253)
    - Reserved:   4 bytes  (0x00000001)

[FINS Frame: variable]  -- Command=0x00000002 时，紧接 Wrapper Header 之后
  [FINS Header: 10 bytes，固定]
  - ICF:   1 byte  (Information Control Field，控制字节)
               bit7: 1=命令帧，0=应答帧
               bit6: 1=应答请求（需要对方回复），0=无需回复
               bit0: 0=Gateway使用 (通常固定)
               请求帧典型值: 0x80 (bit7=1，命令；bit6=0，不需回复确认)
               应答帧典型值: 0xC0 (bit7=1，命令；bit6=1，应答)
               实测值：{0x80, 0xC0}，GT 标为 message_type
  - RSV:   1 byte  (保留，固定 0x00)
  - GCT:   1 byte  (Gateway Count，允许经过的网关数)
               实测：命令帧(ICF=0x80)→GCT=2，应答帧(ICF=0xC0)→GCT=7
               GCT 值随 ICF 变化，非单一常数，GT 标为 data
  - DNA:   1 byte  (Destination Network Address，0x00=本地网络；本数据集恒为 0x00，GT 标为 data)
  - DA1:   1 byte  (Destination Node Address，目标节点号)
               实测（请求/响应地址互换）：
               ICF=0x80（命令帧）: DA1=0x00（PLC），SA1=0xFD=253（上位机）
               ICF=0xC0（应答帧）: DA1=0xFD=253（上位机），SA1=0x00（PLC）
               GT 标为 address_field
  - DA2:   1 byte  (Destination Unit Address，0x00=CPU单元；本数据集恒为 0x00，GT 标为 data)
  - SNA:   1 byte  (Source Network Address，0x00=本地网络；本数据集恒为 0x00，GT 标为 data)
  - SA1:   1 byte  (Source Node Address，源节点号；详见 DA1 说明，GT 标为 address_field)
  - SA2:   1 byte  (Source Unit Address，0x00=CPU单元；本数据集恒为 0x00，GT 标为 data)
  - SID:   1 byte  (Service ID，请求响应配对标识；实测 150 种不同值，范围 50~199，GT 标为 sequence_number)

  [FINS Command Code: 2 bytes，固定]  ← 关键字段，决定消息类型
  - MRC:   1 byte  (Main Request Code，主命令码)
  - SRC:   1 byte  (Sub Request Code，子命令码)
    MRC+SRC 组合对照表（来自本批流量实测 + Omron W421规范，全量过滤后数据 N=1341）：
      0x01 0x01 = MemoryAreaRead       (内存区域读，高频轮询；实测715条)
      0x02 0x01 = ParameterAreaRead    (参数区读；实测4条)
      0x02 0x02 = ParameterAreaWrite   (参数区写，下载时使用；实测36条)
      0x03 0x06 = ProgramAreaWrite     (程序区写，下载程序；实测36条)
      0x03 0x07 = ProgramAreaClear     (程序区清除；实测6条)
      0x03 0x08 = (TaskArea操作，未公开子码；实测4条)
      0x03 0x30 = (程序传输辅助命令；实测10条)
      0x04 0x01 = Run                  (PLC运行；实测4条)
      0x04 0x02 = Stop                 (PLC停止；实测4条)
      0x05 0x01 = ControllerDataRead   (读控制器型号/版本信息；实测34条)
      0x06 0x01 = ControllerStatusRead (读控制器运行状态，高频轮询；实测275条)
      0x06 0x20 = CycleTimeRead        (读扫描周期时间；实测181条)
      0x0C 0x01 = (链接状态读，未公开；实测2条)
      0x0C 0x03 = (链接数据读，未公开；实测2条)
      0x22 0x01 = ErrorClear           (清除错误；实测6条)
      0x22 0x02 = (错误日志读；实测2条)
      0x22 0x03 = (错误日志清除；实测6条)
      0x22 0x05 = (错误日志相关；实测6条)
      0x27 0x50 = (文件/任务辅助操作；实测2条)
      0x27 0x51 = (文件/任务辅助操作；实测2条)
      0x27 0x60 = (文件/任务辅助操作；实测2条)
      0x27 0x61 = (文件/任务辅助操作；实测2条)
      注：全量过滤后共 22 种 MRC+SRC 唯一对，MRC 有 9 种值，SRC 有 13 种值。

  -- 应答帧在 MRC+SRC 之后额外有 2 bytes 响应码 --
  [Response Code: 2 bytes，仅应答帧（ICF bit6=1）包含]
  - MRES: 1 byte  (Main Response Code，0x00=正常完成)
  - SRES: 1 byte  (Sub Response Code，0x00=正常完成；非零为具体错误码)

  [Command/Response Data: variable]
  (长度和内容完全取决于 MRC+SRC，以下列出流量中实测的主要命令)

  -- MemoryAreaRead (0x01 0x01) 请求数据（6 bytes）--
    - Memory Area Code: 1 byte  (0xB3=DM区WORD, 0x30=CIO区WORD, 0x06=HR区WORD 等)
    - Begin Address:    2 bytes (起始字地址，Big-Endian)
    - Bit Position:     1 byte  (位号，0x00=字操作)
    - Number of Items:  2 bytes (读取个数，Big-Endian)

  -- MemoryAreaRead (0x01 0x01) 响应数据（MRES+SRES之后）--
    - Data:  variable (Items × 2 bytes/WORD)

  -- ControllerStatusRead (0x06 0x01) 请求数据（2 bytes）--
    - Mode:   2 bytes  (0x0000=普通模式)

  -- ControllerStatusRead (0x06 0x01) 响应数据（32 bytes）--
    - Running State: 1 byte  (0x05=运行, 0x03=停止, 0x04=调试)
    - CPU Mode:      1 byte  (0x02=MONITOR, 0x04=RUN, 0x00=PROGRAM)
    - Fatal Error:   2 bytes
    - Non-Fatal Err: 2 bytes
    - Message Flag:  2 bytes
    - Error Code:    2 bytes
    - Name:         16 bytes (ASCII，控制器名称，不足补空格)
    - Reserved:      2 bytes

  -- CycleTimeRead (0x06 0x20) 请求数据（2 bytes）--
    - Mode:  2 bytes  (0x0100=读当前值, 0x0000=复位)

  -- CycleTimeRead (0x06 0x20) 响应数据（14 bytes）--
    - Max Cycle Time: 4 bytes  (微秒，Big-Endian)
    - Min Cycle Time: 4 bytes  (微秒，Big-Endian)
    - Avg Cycle Time: 4 bytes  (微秒，Big-Endian)
    - Reserved:       2 bytes

  -- ControllerDataRead (0x05 0x01) 请求数据（2 bytes）--
    - Reserved: 2 bytes  (0x0000)

  -- ControllerDataRead (0x05 0x01) 响应数据（162 bytes）--
    - Model:       20 bytes (ASCII，型号名，如 "CP1L-EM30DT-D")
    - Version:     20 bytes (ASCII，系统版本)
    - For System:  40 bytes (系统保留)
    - Area Count:   1 byte
    - Various Sizes: 81 bytes (各内存区大小信息)

  -- ProgramAreaWrite (0x03 0x06) 请求数据（variable）--
    - Program No:   2 bytes  (程序编号，Big-Endian)
    - Begin Word:   4 bytes  (起始字地址，Big-Endian)
    - Words:        2 bytes  (本次传输字数，Big-Endian)
    - Data:        variable  (程序数据，Words×2 bytes)


###补充：FINS/TCP 完整连接序列
1. TCP 三次握手（客户端 → TCP port 9600）
2. FINS/TCP Node Address Request  (Command=0x00, Length=0x0C)
   客户端发: "FINS" + len(0x0C) + cmd(0x00) + err(0x00) + node_data(12B)
3. FINS/TCP Node Address Response (Command=0x01, Length=0x10)
   服务端回: "FINS" + len(0x10) + cmd(0x01) + err(0x00) + client_node + server_node(0xFD) + rsvd
4. FINS Frame 通信（Command=0x02）
   每条消息: "FINS" + len(N) + cmd(0x02) + err(0x00) + FINS_Header(10B) + MRC(1B) + SRC(1B) + Data
   
---字段MRC位于FINS Frame byte 10为消息类型主码，keyword field，字段SRC位于FINS Frame byte 11为消息类型子码，与MRC联合决定消息类型