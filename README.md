# NetGuard

NetGuard is a university project that combines network access control with security monitoring on Ubuntu. It checks whether a user is signing in from an approved device and limits access to the services allowed for that role.

## How access works

1. The login portal identifies the endpoint on a local virtual link.
2. FreeRADIUS checks credentials. The Python policy engine checks device assignment and approval against PostgreSQL.
3. A temporary nftables grant permits selected services. The Linux kernel expires the grant.
4. The web console displays device inventory, authentication events and session history.

## Lab policy

| Role | Admin (8091) | Student (8092) | Guest (8093) |
| --- | --- | --- | --- |
| Staff | Allow | Allow | Allow |
| Student | Block | Allow | Allow |
| Guest | Block | Block | Allow |
| Unknown | Block | Block | Block |

## Results

In an eight-second live session on Ubuntu, Student-PC reached the student and guest services. The admin service stayed blocked. After expiry, all three services were blocked again.

## Monitoring and response

Suricata checks traffic against signatures. Zeek records connection metadata. The team tested these sensors on the student link. A rule-based risk score supports administrator review. Quarantine targets supported virtual links.

## Scope

This repository contains selected source files from the lab. It is not a standalone installer or a full VM backup. The deployment also uses PostgreSQL, FreeRADIUS, UFW, nftables, Linux namespaces and systemd. Local settings, private data, credentials and generated builds are excluded from the intended publication. Review privileged scripts before use in an isolated lab.

## Project team

Muhammad Umer Asghar, Huzaifa Qayyum and Ahmad Hasnain Qureshi
