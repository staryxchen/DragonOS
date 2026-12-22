//! Logical TCP listeners outlive the individual smoltcp accept slots.
//!
//! Consulted after TCP validation and ordinary socket demultiplexing: an
//! unmatched new SYN for a live listener means capacity pressure, not a closed
//! port. No transport-state prediction belongs in this registry.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use smoltcp::wire::IpEndpoint;

use crate::libs::rwsem::RwSem;
use crate::net::socket::inet::common::port::TcpBindDomain;
use crate::net::socket::inet::InetSocket;

const LISTENER_BATCH: usize = 16;

#[derive(Debug)]
struct Listener<S: ?Sized = dyn InetSocket> {
    id: u64,
    domain: TcpBindDomain,
    port: u16,
    device: u32,
    socket: Weak<S>,
}

impl<S: ?Sized> Listener<S> {
    fn matches(&self, local: IpEndpoint, device: u32) -> bool {
        self.port == local.port
            && self.domain.matches(local.addr)
            && (self.device == 0 || self.device == device)
    }
}

/// Namespace TCP listener facts, holding only non-owning weak socket references.
#[derive(Debug)]
pub struct TcpListenerRegistry<S: ?Sized = dyn InetSocket> {
    listeners: RwSem<Vec<Listener<S>>>,
}

impl<S: ?Sized> TcpListenerRegistry<S> {
    pub fn new() -> Self {
        Self {
            listeners: RwSem::new(Vec::new()),
        }
    }

    pub fn register(
        &self,
        id: u64,
        domain: TcpBindDomain,
        port: u16,
        device: u32,
        socket: Weak<S>,
    ) {
        let mut listeners = self.listeners.write();
        let entry = Listener {
            id,
            domain,
            port,
            device,
            socket,
        };
        if let Some(existing) = listeners.iter_mut().find(|listener| listener.id == id) {
            *existing = entry;
        } else {
            listeners.push(entry);
        }
    }

    pub fn update_device(&self, id: u64, device: u32) {
        let mut listeners = self.listeners.write();
        if let Some(existing) = listeners.iter_mut().find(|listener| listener.id == id) {
            existing.device = device;
        }
    }

    pub fn unregister(&self, id: u64) {
        let mut listeners = self.listeners.write();
        if let Some(index) = listeners.iter().position(|listener| listener.id == id) {
            listeners.swap_remove(index);
        }
    }

    /// Visit each live listener matching `(local, device)` without holding the
    /// registry lock during callbacks or `Arc` drops.
    pub(crate) fn for_each_matching(
        &self,
        local: IpEndpoint,
        device: u32,
        mut visit: impl FnMut(&Arc<S>),
    ) {
        let mut cursor = 0;
        let mut end = usize::MAX;
        loop {
            let mut batch: [Option<Arc<S>>; LISTENER_BATCH] = [const { None }; LISTENER_BATCH];
            let mut count = 0;
            let done = {
                let listeners = self.listeners.read();
                end = end.min(listeners.len());
                while cursor < end && count < LISTENER_BATCH {
                    let listener = &listeners[cursor];
                    cursor += 1;
                    if listener.matches(local, device) {
                        if let Some(socket) = listener.socket.upgrade() {
                            batch[count] = Some(socket);
                            count += 1;
                        }
                    }
                }
                cursor >= end
            };
            for socket in batch[..count].iter().flatten() {
                visit(socket);
            }
            if done {
                break;
            }
        }
    }
}

impl<S: ?Sized + core::fmt::Debug + Send + Sync> smoltcp::iface::TcpListenRegistry
    for TcpListenerRegistry<S>
{
    fn is_listening(&self, local_endpoint: IpEndpoint, meta: smoltcp::phy::PacketMeta) -> bool {
        // Called with SocketSet locked: never acquire socket/iface locks here.
        self.listeners
            .read()
            .iter()
            .any(|listener| listener.matches(local_endpoint, meta.id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use smoltcp::iface::TcpListenRegistry;
    use smoltcp::phy::PacketMeta;
    use smoltcp::wire::{IpAddress, Ipv4Address, Ipv6Address};

    #[derive(Debug)]
    struct MockSocket {
        id: u64,
        syn_visits: AtomicUsize,
    }

    impl MockSocket {
        fn new(id: u64) -> Arc<Self> {
            Arc::new(Self {
                id,
                syn_visits: AtomicUsize::new(0),
            })
        }

        fn visit(&self) {
            self.syn_visits.fetch_add(1, Ordering::Relaxed);
        }

        fn visits(&self) -> usize {
            self.syn_visits.load(Ordering::Relaxed)
        }
    }

    fn meta_for(device: u32) -> PacketMeta {
        let mut meta = PacketMeta::default();
        meta.id = device;
        meta
    }

    #[test]
    fn matches_only_target_port() {
        let registry = TcpListenerRegistry::<MockSocket>::new();
        let sock_80 = MockSocket::new(1);
        let sock_443 = MockSocket::new(2);
        let domain = TcpBindDomain::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), false);

        registry.register(1, domain, 80, 0, Arc::downgrade(&sock_80));
        registry.register(2, domain, 443, 0, Arc::downgrade(&sock_443));

        let ep80 = IpEndpoint::new(IpAddress::v4(10, 0, 0, 1), 80);
        let ep8080 = IpEndpoint::new(IpAddress::v4(10, 0, 0, 1), 8080);

        let mut seen = Vec::new();
        registry.for_each_matching(ep80, 1, |sock| {
            sock.visit();
            seen.push(sock.id);
        });
        assert_eq!(seen, vec![1]);
        assert_eq!(sock_80.visits(), 1);
        assert_eq!(sock_443.visits(), 0);

        seen.clear();
        registry.for_each_matching(ep8080, 1, |sock| seen.push(sock.id));
        assert!(seen.is_empty());
        assert!(!registry.is_listening(ep8080, meta_for(1)));
    }

    #[test]
    fn matches_tcp_bind_domain_v4_v6_and_dual_stack() {
        let registry = TcpListenerRegistry::<MockSocket>::new();
        let v4_specific = MockSocket::new(1);
        let v4_any = MockSocket::new(2);
        let v6_only_any = MockSocket::new(3);
        let v6_dual_any = MockSocket::new(4);
        let v6_specific = MockSocket::new(5);

        let v4_addr = IpAddress::v4(192, 0, 2, 10);
        let v4_other = IpAddress::v4(192, 0, 2, 20);
        let v6_addr = IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let v6_other = IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));

        registry.register(
            1,
            TcpBindDomain::new(v4_addr, false),
            8080,
            0,
            Arc::downgrade(&v4_specific),
        );
        registry.register(
            2,
            TcpBindDomain::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), false),
            8080,
            0,
            Arc::downgrade(&v4_any),
        );
        registry.register(
            3,
            TcpBindDomain::new(IpAddress::Ipv6(Ipv6Address::UNSPECIFIED), true),
            8080,
            0,
            Arc::downgrade(&v6_only_any),
        );
        registry.register(
            4,
            TcpBindDomain::new(IpAddress::Ipv6(Ipv6Address::UNSPECIFIED), false),
            8080,
            0,
            Arc::downgrade(&v6_dual_any),
        );
        registry.register(
            5,
            TcpBindDomain::new(v6_addr, true),
            8080,
            0,
            Arc::downgrade(&v6_specific),
        );

        let collect = |addr: IpAddress| {
            let mut ids = Vec::new();
            registry.for_each_matching(IpEndpoint::new(addr, 8080), 0, |sock| ids.push(sock.id));
            ids.sort();
            ids
        };

        assert_eq!(collect(v4_addr), vec![1, 2, 4]);
        assert_eq!(collect(v4_other), vec![2, 4]);
        assert_eq!(collect(v6_addr), vec![3, 4, 5]);
        assert_eq!(collect(v6_other), vec![3, 4]);
    }

    #[test]
    fn filters_so_bindtodevice_and_updates_device_in_place() {
        let registry = TcpListenerRegistry::<MockSocket>::new();
        let unbound_dev = MockSocket::new(1);
        let bound_dev2 = MockSocket::new(2);
        let domain = TcpBindDomain::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), false);
        let ep = IpEndpoint::new(IpAddress::v4(10, 0, 0, 1), 9000);

        registry.register(1, domain, 9000, 0, Arc::downgrade(&unbound_dev));
        registry.register(2, domain, 9000, 2, Arc::downgrade(&bound_dev2));

        let collect = |dev: u32| {
            let mut ids = Vec::new();
            registry.for_each_matching(ep, dev, |sock| ids.push(sock.id));
            ids.sort();
            ids
        };

        assert_eq!(collect(1), vec![1]);
        assert_eq!(collect(2), vec![1, 2]);
        assert!(registry.is_listening(ep, meta_for(2)));

        // Rebind listener 2 to device 3 without losing its weak socket handle.
        registry.update_device(2, 3);
        assert_eq!(collect(2), vec![1]);
        assert_eq!(collect(3), vec![1, 2]);

        // Clear SO_BINDTODEVICE on listener 2 (device = 0 matches any device).
        registry.update_device(2, 0);
        assert_eq!(collect(7), vec![1, 2]);

        // Updating a nonexistent listener id is a safe no-op.
        registry.update_device(999, 5);
        assert_eq!(collect(7), vec![1, 2]);
    }

    #[test]
    fn skips_dropped_weak_handles_and_handles_unregister() {
        let registry = TcpListenerRegistry::<MockSocket>::new();
        let live = MockSocket::new(1);
        let dropped = MockSocket::new(2);
        let domain = TcpBindDomain::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), false);
        let ep = IpEndpoint::new(IpAddress::v4(10, 0, 0, 1), 7000);

        registry.register(1, domain, 7000, 0, Arc::downgrade(&live));
        registry.register(2, domain, 7000, 0, Arc::downgrade(&dropped));
        drop(dropped);

        let mut seen = Vec::new();
        registry.for_each_matching(ep, 1, |sock| seen.push(sock.id));
        assert_eq!(seen, vec![1]);

        registry.unregister(1);
        seen.clear();
        registry.for_each_matching(ep, 1, |sock| seen.push(sock.id));
        assert!(seen.is_empty());
        assert!(registry.is_listening(ep, meta_for(1)));

        registry.unregister(2);
        assert!(!registry.is_listening(ep, meta_for(1)));
    }

    #[test]
    fn visits_all_reuseport_listeners_across_multiple_batches_and_releases_lock() {
        let registry = TcpListenerRegistry::<MockSocket>::new();
        let domain = TcpBindDomain::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), false);
        let ep = IpEndpoint::new(IpAddress::v4(10, 0, 0, 1), 80);
        let total = LISTENER_BATCH * 2 + 5;

        let sockets: Vec<Arc<MockSocket>> = (0..total as u64).map(MockSocket::new).collect();
        for sock in &sockets {
            registry.register(sock.id, domain, 80, 0, Arc::downgrade(sock));
        }

        let mut seen = Vec::new();
        registry.for_each_matching(ep, 1, |sock| {
            // Proves the registry read lock is dropped before invoking the callback:
            // acquiring a write lock inside the callback must not deadlock.
            registry.update_device(sock.id, 0);
            sock.visit();
            seen.push(sock.id);
        });

        assert_eq!(seen.len(), total);
        for sock in &sockets {
            assert_eq!(sock.visits(), 1);
        }
    }

    #[test]
    fn syn_burst_visits_only_matching_listener_with_thousand_established_sockets() {
        let registry = TcpListenerRegistry::<MockSocket>::new();
        let domain = TcpBindDomain::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), false);
        let listener = MockSocket::new(0);
        let established: Vec<Arc<MockSocket>> = (1..=1000).map(MockSocket::new).collect();

        // Only listening sockets register in TcpListenerRegistry; established
        // sockets remain outside this registry.
        registry.register(0, domain, 80, 0, Arc::downgrade(&listener));

        let syn_burst = 1000;
        let ep = IpEndpoint::new(IpAddress::v4(10, 0, 0, 1), 80);
        for _ in 0..syn_burst {
            registry.for_each_matching(ep, 1, |sock| sock.visit());
        }

        assert_eq!(listener.visits(), syn_burst);
        assert!(established.iter().all(|sock| sock.visits() == 0));
    }
}
