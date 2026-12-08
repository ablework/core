//! Generated Protobuf messages and Tonic gRPC stubs.

pub mod vault {
    pub mod v1 {
        #![allow(clippy::all, clippy::pedantic, missing_docs)]
        tonic::include_proto!("ablework.vault.v1");

        /// Encoded `FileDescriptorSet` for `VaultService` gRPC server reflection.
        pub const FILE_DESCRIPTOR_SET: &[u8] =
            include_bytes!(concat!(env!("OUT_DIR"), "/vault_descriptor.bin"));
    }
}

pub mod graph {
    pub mod v1 {
        #![allow(clippy::all, clippy::pedantic, missing_docs)]
        tonic::include_proto!("ablework.graph.v1");

        /// Encoded `FileDescriptorSet` for `GraphService` gRPC server reflection.
        pub const FILE_DESCRIPTOR_SET: &[u8] =
            include_bytes!(concat!(env!("OUT_DIR"), "/graph_descriptor.bin"));
    }
}

pub mod domain {
    pub mod v1 {
        #![allow(clippy::all, clippy::pedantic, missing_docs)]
        tonic::include_proto!("ablework.domain.v1");

        /// Encoded `FileDescriptorSet` for `DomainService` gRPC server reflection.
        pub const FILE_DESCRIPTOR_SET: &[u8] =
            include_bytes!(concat!(env!("OUT_DIR"), "/domain_descriptor.bin"));
    }
}
