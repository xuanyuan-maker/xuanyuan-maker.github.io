---
title: test_your_nc 题解
date: 2026-12-06 18:23:26
tags:
  - CTF
  - 平台：CTF2
  - 题解
  - netcat
  - TLS
categories:
  - - CTF题解
    - Pwn
---

# test_your_nc 题解

## 0x00 题目元数据

| 项目 | 信息 |
| --- | --- |
| 平台 | CTF2 靶场 |
| 入口 | `8f74972c63366a1fe841ec4d.tcp-ctf2.dasctf.com:9999` |
| 传输 | TLS（自签证书） |
| flag 格式 | `CTF2{...}` |

## 0x01 思路

题目名字已经把提示写脸上了：`test_your_nc`，直接 nc 即可。不过现在靶场升级了，这个入口外面套了 TLS，直接 nc 连不上，用它给的 `openssl s_client` 连接就行。

`-servername` 不要省，不带的话拿到的可能是默认证书；握手时的 `verify error:num=18:self-signed certificate` 是自签证书的正常输出，不影响连接。

## 0x02 利用过程

```bash
openssl s_client -connect 8f74972c63366a1fe841ec4d.tcp-ctf2.dasctf.com:9999 -servername 8f74972c63366a1fe841ec4d.tcp-ctf2.dasctf.com -quiet
```

连上之后是一个 shell，flag 不会自己出来，还需要自己读一下：

```bash
cat flag
```

![image-20261206182722190](test-your-nc/image-20261206182722190.png)

## 0x03 结果

```
CTF2{3988673c-4c8f-46a2-8907-296cc96ba1a1}
```
