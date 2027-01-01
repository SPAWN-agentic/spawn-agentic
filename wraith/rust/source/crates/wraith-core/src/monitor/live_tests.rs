 fn proc(pid:u32,name:&str)->ProcessEntry{ProcessEntry{pid,name:name.into(),..Default::default()}}
use super::*;


 fn wp(p:u16)->u32{p.to_be() as u32}
 fn ip(a:[u8;4])->u32{u32::from_ne_bytes(a)}
 const BASE:&str="  TCP    127.0.0.1:8000    0.0.0.0:0    LISTENING    100\r\n  TCP    192.168.1.5:50000  203.0.113.8:443  ESTABLISHED  100\r\n";
 fn mapped(text:&str)->Vec<ConnectionEntry>{
   let mut c=parse_netstat(text);map_processes(&mut c,&[proc(100,"known.exe"),proc(200,"new.exe")],&mut BTreeMap::new());c
 }


    #[test]
    fn parser_tasklist_csv_without_header() {

 let p=parse_tasklist_csv("\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"\r\n\"app.exe\",\"412\",\"Console\",\"1\",\"12,000 K\"\r\n");
 assert_eq!(p,vec![proc(0,"System Idle Process"),proc(412,"app.exe")]);

    }

    #[test]
    fn parser_tasklist_csv_escaped_characters() {

 let p=parse_tasklist_csv("\"a,\"\"b.exe\",\"42\",\"Console\",\"1\",\"1 K\"\n");
 assert_eq!(p[0].name,"a,\"b.exe");

    }

    #[test]
    fn parser_tasklist_skips_headers_and_invalid_rows() {

 let p=parse_tasklist_csv("\"Image Name\",\"PID\",\"Session Name\"\nINFO: No tasks are running\n\"bad.exe\",\"abc\"\n\"broken,3\n\"ok.exe\",\"7\"\n");
 assert_eq!(p,vec![proc(7,"ok.exe")]);

    }

    #[test]
    fn parser_tasklist_leaves_parent_and_path_unknown() {

 let p=parse_tasklist_csv("\"app.exe\",\"42\"\n");assert_eq!(p[0].parent_pid,None);assert_eq!(p[0].image_path,None);

    }

    #[test]
    fn parser_netstat_tcp_listener() {

 let c=parse_netstat("  TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    1024\r\n");
 assert_eq!(c.len(),1);assert_eq!((c[0].proto.as_str(),c[0].local.as_str(),c[0].state.as_str(),c[0].pid),("TCP","0.0.0.0:135","LISTENING",1024));
 assert!(c[0].remote.is_empty());

    }

    #[test]
    fn parser_netstat_tcp_established() {

 let c=parse_netstat(BASE);let c=&c[1];
 assert_eq!(c.local,"192.168.1.5:50000");assert_eq!(c.remote,"203.0.113.8:443");assert_eq!(c.state,"ESTABLISHED");assert_eq!(c.pid,100);

    }

    #[test]
    fn parser_netstat_ipv6() {

 let c=parse_netstat("TCP [::1]:9000 [::]:0 LISTENING 10\nTCP [2001:db8::2]:5000 [2001:db8::1]:443 ESTABLISHED 11\nTCP [fe80::1%12]:7000 [::]:0 LISTENING 12\n");
 assert_eq!(c.len(),3);assert_eq!(c[0].local,"[::1]:9000");assert_eq!(c[1].remote,"[2001:db8::1]:443");assert_eq!(c[2].local_ip,"fe80::1");assert_eq!(c[1].proto,"TCP6");

    }

    #[test]
    fn parser_netstat_udp() {

 let c=parse_netstat("UDP 0.0.0.0:5353 *:* 88\nUDP [::]:5355 *:* 89\n");
 assert_eq!(c.len(),2);assert_eq!(c[0].proto,"UDP");assert_eq!(c[0].state,"LISTENING");assert_eq!(c[0].pid,88);assert_eq!(c[1].proto,"UDP6");

    }

    #[test]
    fn parser_netstat_ignores_other_states_and_noise() {

 let c=parse_netstat("Active Connections\n Proto Local Address Foreign Address State PID\nTCP 1.2.3.4:1 5.6.7.8:2 TIME_WAIT 0\nTCP broken 5.6.7.8:2 ESTABLISHED 1\n");
 assert!(c.is_empty());

    }

    #[test]
    fn native_tcp4_mapping_decodes_network_byte_order() {

 let mut c=ConnectionEntry::default();
 map_native_row(NativeRow::Tcp4{state:5,local_addr:ip([192,168,1,5]),local_port:wp(50000),remote_addr:ip([203,0,113,8]),remote_port:wp(443),pid:100},&mut c);
 assert_eq!((c.local.as_str(),c.remote.as_str(),c.state.as_str(),c.pid),("192.168.1.5:50000","203.0.113.8:443","ESTABLISHED",100));

    }

    #[test]
    fn native_tcp6_mapping() {

 let mut c=ConnectionEntry::default();
 map_native_row(NativeRow::Tcp6{state:2,local_addr:Ipv6Addr::UNSPECIFIED.octets(),local_port:wp(8080),remote_addr:[0;16],remote_port:0,pid:9},&mut c);
 assert_eq!((c.proto.as_str(),c.local.as_str(),c.remote.as_str(),c.state.as_str()),("TCP6","[::]:8080","","LISTENING"));

    }

    #[test]
    fn native_udp4_mapping() {

 let mut c=ConnectionEntry::default();
 map_native_row(NativeRow::Udp4{local_addr:ip([0,0,0,0]),local_port:wp(53),pid:4},&mut c);
 assert_eq!((c.proto.as_str(),c.local.as_str(),c.state.as_str(),c.pid),("UDP","0.0.0.0:53","LISTENING",4));

    }

    #[test]
    fn native_udp6_mapping() {

 let mut c=ConnectionEntry::default();
 map_native_row(NativeRow::Udp6{local_addr:Ipv6Addr::LOCALHOST.octets(),local_port:wp(53),pid:4},&mut c);
 assert_eq!((c.proto.as_str(),c.local.as_str()),("UDP6","[::1]:53"));

    }

    #[test]
    fn native_tcp_state_mapping() {

 assert_eq!((tcp_state_name(1),tcp_state_name(2),tcp_state_name(5),tcp_state_name(11),tcp_state_name(99)),("CLOSED","LISTENING","ESTABLISHED","TIME_WAIT","UNKNOWN"));

    }

    #[test]
    fn connections_map_to_owning_process() {

 let c=mapped(BASE);assert!(c.iter().all(|c|c.process_name=="known.exe" && c.pid==100));

    }

    #[test]
    fn connections_with_missing_process_remain_unattributed() {

 let c=mapped("TCP 192.168.1.5:50000 203.0.113.8:443 ESTABLISHED 999\n");
 assert!(c[0].process_name.is_empty());assert_eq!(display_process(&c[0]),"pid:999");

    }

    #[test]
    fn network_first_cycle_establishes_baseline() {

 let mut b=NetworkBaseline::default();let mut c=mapped("TCP 0.0.0.0:80 0.0.0.0:0 LISTENING 100\n");
 assert!(b.evaluate(&mut c).is_empty());assert!(b.is_ready());

    }

    #[test]
    fn network_flags_new_nonloopback_listener() {

 let mut b=NetworkBaseline::default();b.evaluate(&mut mapped(BASE));
 let mut c=mapped("TCP 0.0.0.0:8080 0.0.0.0:0 LISTENING 100\n");let f=b.evaluate(&mut c);
 assert_eq!(f.len(),1);assert_eq!(f[0].kind,"new-listener");assert_eq!(f[0].severity,"high");assert_eq!(c[0].flag,"new-listener");

    }

    #[test]
    fn network_flags_new_ipv6_udp_listener() {

 let mut b=NetworkBaseline::default();b.evaluate(&mut mapped(BASE));
 let mut c=mapped("UDP [::]:9000 *:* 100\n");assert_eq!(b.evaluate(&mut c)[0].kind,"new-listener");

    }

    #[test]
    fn network_ignores_loopback_listener() {

 let mut b=NetworkBaseline::default();b.evaluate(&mut mapped(BASE));
 let mut c=mapped("TCP 127.0.0.2:9000 0.0.0.0:0 LISTENING 100\nTCP [::1]:9001 [::]:0 LISTENING 100\n");
 assert!(b.evaluate(&mut c).is_empty());

    }

    #[test]
    fn network_ignores_existing_listener_after_pid_change() {

 let mut b=NetworkBaseline::default();b.evaluate(&mut mapped("TCP 0.0.0.0:80 0.0.0.0:0 LISTENING 100\n"));
 let mut c=mapped("TCP 0.0.0.0:80 0.0.0.0:0 LISTENING 100\n");c[0].pid=555;
 assert!(b.evaluate(&mut c).is_empty());

    }

    #[test]
    fn network_flags_connection_from_unknown_process() {

 let mut b=NetworkBaseline::default();b.evaluate(&mut mapped(BASE));
 let mut c=mapped("TCP 192.168.1.5:50001 203.0.113.8:443 ESTABLISHED 200\n");let f=b.evaluate(&mut c);
 assert_eq!(f.len(),1);assert_eq!(f[0].kind,"unknown-process");assert_eq!(f[0].subject,"new.exe");

    }

    #[test]
    fn network_flags_connection_with_unresolved_owner() {

 let mut b=NetworkBaseline::default();b.evaluate(&mut mapped(BASE));
 let mut c=mapped("TCP 192.168.1.5:50001 203.0.113.8:443 ESTABLISHED 999\n");
 b.evaluate(&mut c);assert_eq!(c[0].flag,"unknown-process");

    }

    #[test]
    fn network_does_not_flag_known_process_connection() {

 let mut b=NetworkBaseline::default();b.evaluate(&mut mapped(BASE));
 let mut c=mapped("TCP 192.168.1.5:50002 198.51.100.2:443 ESTABLISHED 100\n");assert!(b.evaluate(&mut c).is_empty());

    }

    #[test]
    fn network_listener_process_counts_as_seen() {

 let mut b=NetworkBaseline::default();b.evaluate(&mut mapped("TCP 0.0.0.0:80 0.0.0.0:0 LISTENING 200\n"));
 let mut c=mapped("TCP 192.168.1.5:50002 198.51.100.2:443 ESTABLISHED 200\n");assert!(b.evaluate(&mut c).is_empty());

    }

    #[test]
    fn network_ignores_link_local_connections() {

 let mut b=NetworkBaseline::default();b.evaluate(&mut mapped(BASE));
 let mut c=mapped("TCP [2001:db8::1]:5000 [fe80::1]:443 ESTABLISHED 200\nUDP 169.254.1.1:9000 *:* 200\n");
 assert!(b.evaluate(&mut c).is_empty());

    }

    #[test]
    fn network_reports_new_finding_only_once() {

 let mut b=NetworkBaseline::default();b.evaluate(&mut mapped(BASE));
 let t="TCP 0.0.0.0:8080 0.0.0.0:0 LISTENING 100\n";
 assert_eq!(b.evaluate(&mut mapped(t)).len(),1);assert!(b.evaluate(&mut mapped(t)).is_empty());

    }

    #[test]
    fn live_monitor_keeps_flag_visible_while_listener_exists() {

 let mut m=LiveMonitor::default();m.ingest(vec![proc(100,"known.exe")],parse_netstat(BASE));
 let t="TCP 0.0.0.0:8080 0.0.0.0:0 LISTENING 100\n";
 m.ingest(vec![proc(100,"known.exe")],parse_netstat(t));
 m.ingest(vec![proc(100,"known.exe")],parse_netstat(t));
 assert_eq!(m.connections[0].flag,"new-listener");

    }

    #[test]
    fn live_monitor_clears_flag_after_connection_closes() {

 let mut m=LiveMonitor::default();m.ingest(vec![proc(100,"known.exe")],parse_netstat(BASE));
 m.ingest(vec![proc(100,"known.exe")],parse_netstat("TCP 0.0.0.0:8080 0.0.0.0:0 LISTENING 100\n"));
 m.ingest(vec![proc(100,"known.exe")],vec![]);
 assert!(m.visible_flags.is_empty());

    }

    #[test]
    fn network_saved_baseline_diff() {

 let base=mapped(BASE);let cur=mapped("TCP 0.0.0.0:8080 0.0.0.0:0 LISTENING 100\n");
 let f=diff_network(&base,&cur);assert_eq!(f.len(),1);assert_eq!(f[0].kind,"new-listener");

    }

    #[test]
    fn parser_reuses_existing_row_buffers() {

 let mut c=parse_netstat(BASE);let ptr=c[1].local.as_ptr();let cap=c.capacity();
 parse_netstat_into("TCP 192.168.1.5:50000 203.0.113.8:443 ESTABLISHED 100\n",&mut c);
 // The first row grew only if needed; subsequent identical parses retain capacity.
 let p1=c[0].local.as_ptr();let cap1=c.capacity();
 parse_netstat_into("TCP 192.168.1.5:50000 203.0.113.8:443 ESTABLISHED 100\n",&mut c);
 assert_eq!(c.len(),1);assert_eq!(c[0].local.as_ptr(),p1);assert_eq!(c.capacity(),cap1);
 let _=(ptr,cap);

    }


#[test]
fn partial_monitor_poll_keeps_available_data() {
    let mut m = LiveMonitor::default();
    m.ingest(
        vec![ProcessEntry { pid: 10, name: "old.exe".into(), ..Default::default() }],
        vec![ConnectionEntry { proto: "TCP".into(), local: "127.0.0.1:1000".into(), ..Default::default() }],
    );
    m.pending_processes = vec![ProcessEntry { pid: 20, name: "new.exe".into(), ..Default::default() }];
    m.pending_connections.clear();
    m.finish_poll(Ok(()), Err("access denied".into()));
    assert_eq!(m.processes.len(), 1);
    assert_eq!(m.processes[0].name, "new.exe");
    assert_eq!(m.connections.len(), 1);
    assert_eq!(m.connections[0].local, "127.0.0.1:1000");
    let note = m.availability_note().unwrap();
    assert!(note.contains("connections unavailable"));
    assert!(note.contains("1 process path(s) unavailable"));
    assert!(note.contains("1 connection owner(s) unavailable"));

    m.pending_connections.clear();
    m.finish_poll(Ok(()), Ok(()));
    assert!(m.error.is_none());
}
