//! gRPC implementation of `ablework.graph.v1.GraphService`.

use std::collections::{BTreeMap, HashMap};

use graph::{
    Confidence, Direction, Edge, EdgeInput, Entity, EntityId, EntityInput, EntityKind, EntityQuery,
    Evidence, EvidenceInput, FactBatch, FactPredicate, GraphError, GraphStats, GraphStore,
    ListFilter, Neighbor, NeighborQuery, Relation, Subgraph, TraverseQuery,
};
use proto::graph::v1 as pb;
use proto::graph::v1::graph_service_server::{GraphService, GraphServiceServer};
use tonic::{Request, Response, Status};

use crate::vault::MAX_MESSAGE_BYTES;

/// Tonic gRPC service backed by a [`GraphStore`].
#[derive(Debug, Clone)]
pub struct GraphGrpcService {
    store: GraphStore,
}

impl GraphGrpcService {
    /// Wraps `store` as a gRPC service.
    #[must_use]
    pub fn new(store: GraphStore) -> Self {
        Self { store }
    }

    /// Converts this service into a [`GraphServiceServer`] with the workspace
    /// message-size limit (`64 MiB`).
    #[must_use]
    pub fn into_server(self) -> GraphServiceServer<Self> {
        GraphServiceServer::new(self)
            .max_decoding_message_size(MAX_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
    }

    async fn run_blocking<F, T>(&self, task: F) -> Result<T, Status>
    where
        F: FnOnce(&GraphStore) -> Result<T, Status> + Send + 'static,
        T: Send + 'static,
    {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || task(&store))
            .await
            .map_err(|error| Status::internal(format!("blocking graph task failed: {error}")))?
    }
}

#[tonic::async_trait]
impl GraphService for GraphGrpcService {
    async fn upsert_facts(
        &self,
        request: Request<pb::UpsertFactsRequest>,
    ) -> Result<Response<pb::UpsertFactsResponse>, Status> {
        let req = request.into_inner();
        let batch = batch_from_proto(req)?;
        let res = self
            .run_blocking(move |store| store.upsert_batch(&batch).map_err(status_from_error))
            .await?;
        Ok(Response::new(pb::UpsertFactsResponse {
            revision: res.revision,
            entities_upserted: res.entities_upserted as u64,
            edges_upserted: res.edges_upserted as u64,
            evidence_added: res.evidence_added as u64,
        }))
    }

    async fn get_entity(
        &self,
        request: Request<pb::GetEntityRequest>,
    ) -> Result<Response<pb::Entity>, Status> {
        let id = EntityId::new(request.into_inner().id).map_err(status_from_error)?;
        let entity = self
            .run_blocking(move |store| store.get_entity(&id).map_err(status_from_error))
            .await?;
        Ok(Response::new(entity_to_proto(entity)))
    }

    async fn list_entities(
        &self,
        request: Request<pb::ListEntitiesRequest>,
    ) -> Result<Response<pb::ListEntitiesResponse>, Status> {
        let req = request.into_inner();
        let filter = ListFilter {
            kind: req
                .kind
                .map(EntityKind::new)
                .transpose()
                .map_err(status_from_error)?,
            label_contains: req.label_contains,
            property_key: req.property_key,
            property_value: req.property_value,
            limit: req.limit as usize,
        };
        let entities = self
            .run_blocking(move |store| store.list_entities(&filter).map_err(status_from_error))
            .await?;
        Ok(Response::new(pb::ListEntitiesResponse {
            entities: entities.into_iter().map(entity_to_proto).collect(),
        }))
    }

    async fn get_neighbors(
        &self,
        request: Request<pb::GetNeighborsRequest>,
    ) -> Result<Response<pb::GetNeighborsResponse>, Status> {
        let req = request.into_inner();
        let query = NeighborQuery {
            entity: EntityId::new(req.entity).map_err(status_from_error)?,
            direction: direction_from_proto(req.direction)?,
            relations: req
                .relations
                .into_iter()
                .map(Relation::new)
                .collect::<Result<Vec<_>, _>>()
                .map_err(status_from_error)?,
            include_evidence: req.include_evidence,
            limit: req.limit as usize,
        };
        let neighbors = self
            .run_blocking(move |store| store.neighbors(&query).map_err(status_from_error))
            .await?;
        Ok(Response::new(pb::GetNeighborsResponse {
            neighbors: neighbors.into_iter().map(neighbor_to_proto).collect(),
        }))
    }

    async fn traverse(
        &self,
        request: Request<pb::TraverseRequest>,
    ) -> Result<Response<pb::Subgraph>, Status> {
        let req = request.into_inner();
        let query = TraverseQuery {
            start: EntityId::new(req.start).map_err(status_from_error)?,
            direction: direction_from_proto(req.direction)?,
            relations: req
                .relations
                .into_iter()
                .map(Relation::new)
                .collect::<Result<Vec<_>, _>>()
                .map_err(status_from_error)?,
            max_depth: req.max_depth,
            max_nodes: req.max_nodes as usize,
        };
        let sub = self
            .run_blocking(move |store| store.traverse(&query).map_err(status_from_error))
            .await?;
        Ok(Response::new(subgraph_to_proto(sub)))
    }

    async fn query_entities(
        &self,
        request: Request<pb::QueryEntitiesRequest>,
    ) -> Result<Response<pb::QueryEntitiesResponse>, Status> {
        let req = request.into_inner();
        let query = EntityQuery {
            kind: req
                .kind
                .map(EntityKind::new)
                .transpose()
                .map_err(status_from_error)?,
            predicates: req
                .predicates
                .into_iter()
                .map(predicate_from_proto)
                .collect::<Result<Vec<_>, _>>()?,
            limit: req.limit as usize,
        };
        let entities = self
            .run_blocking(move |store| store.query_entities(&query).map_err(status_from_error))
            .await?;
        Ok(Response::new(pb::QueryEntitiesResponse {
            entities: entities.into_iter().map(entity_to_proto).collect(),
        }))
    }

    async fn get_stats(
        &self,
        _request: Request<pb::GetStatsRequest>,
    ) -> Result<Response<pb::GraphStats>, Status> {
        let stats = self
            .run_blocking(|store| store.stats().map_err(status_from_error))
            .await?;
        Ok(Response::new(stats_to_proto(stats)))
    }

    async fn delete_entity(
        &self,
        request: Request<pb::DeleteEntityRequest>,
    ) -> Result<Response<pb::DeleteEntityResponse>, Status> {
        let id = EntityId::new(request.into_inner().id).map_err(status_from_error)?;
        let deleted = self
            .run_blocking(move |store| store.delete_entity(&id).map_err(status_from_error))
            .await?;
        Ok(Response::new(pb::DeleteEntityResponse { deleted }))
    }
}

fn batch_from_proto(req: pb::UpsertFactsRequest) -> Result<FactBatch, Status> {
    let entities = req
        .entities
        .into_iter()
        .map(entity_from_proto)
        .collect::<Result<Vec<_>, _>>()?;
    let edges = req
        .edges
        .into_iter()
        .map(edge_from_proto)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(FactBatch { entities, edges })
}

fn entity_from_proto(entity: pb::EntityInput) -> Result<EntityInput, Status> {
    Ok(EntityInput {
        id: EntityId::new(entity.id).map_err(status_from_error)?,
        kind: EntityKind::new(entity.kind).map_err(status_from_error)?,
        label: entity.label,
        properties: to_btree(entity.properties),
    })
}

fn edge_from_proto(edge: pb::EdgeInput) -> Result<EdgeInput, Status> {
    Ok(EdgeInput {
        from: EntityId::new(edge.from).map_err(status_from_error)?,
        relation: Relation::new(edge.relation).map_err(status_from_error)?,
        to: EntityId::new(edge.to).map_err(status_from_error)?,
        properties: to_btree(edge.properties),
        evidence: edge
            .evidence
            .into_iter()
            .map(evidence_from_proto)
            .collect::<Result<Vec<_>, _>>()?,
    })
}

fn evidence_from_proto(ev: pb::EvidenceInput) -> Result<EvidenceInput, Status> {
    Ok(EvidenceInput {
        source: ev.source,
        analyzer: ev.analyzer,
        confidence: confidence_from_proto(ev.confidence)?,
        detail: ev.detail,
        attributes: to_btree(ev.attributes),
    })
}

fn predicate_from_proto(pred: pb::FactPredicate) -> Result<FactPredicate, Status> {
    Ok(FactPredicate {
        direction: direction_from_proto(pred.direction)?,
        relation: Relation::new(pred.relation).map_err(status_from_error)?,
        peer_id: pred
            .peer_id
            .map(EntityId::new)
            .transpose()
            .map_err(status_from_error)?,
        peer_kind: pred
            .peer_kind
            .map(EntityKind::new)
            .transpose()
            .map_err(status_from_error)?,
    })
}

fn entity_to_proto(entity: Entity) -> pb::Entity {
    pb::Entity {
        id: entity.id.into(),
        kind: entity.kind.into(),
        label: entity.label,
        properties: to_hashmap(entity.properties),
        first_rev: entity.first_rev,
        last_rev: entity.last_rev,
    }
}

fn edge_to_proto(edge: Edge) -> pb::Edge {
    pb::Edge {
        from: edge.from.into(),
        relation: edge.relation.into(),
        to: edge.to.into(),
        properties: to_hashmap(edge.properties),
        first_rev: edge.first_rev,
        last_rev: edge.last_rev,
        evidence: edge.evidence.into_iter().map(evidence_to_proto).collect(),
    }
}

fn evidence_to_proto(ev: Evidence) -> pb::Evidence {
    pb::Evidence {
        id: ev.id,
        source: ev.source,
        analyzer: ev.analyzer,
        confidence: confidence_to_proto(ev.confidence) as i32,
        detail: ev.detail,
        attributes: to_hashmap(ev.attributes),
        rev: ev.rev,
    }
}

fn neighbor_to_proto(neighbor: Neighbor) -> pb::Neighbor {
    pb::Neighbor {
        edge: Some(edge_to_proto(neighbor.edge)),
        peer: Some(entity_to_proto(neighbor.peer)),
        direction: direction_to_proto(neighbor.direction) as i32,
    }
}

fn subgraph_to_proto(sub: Subgraph) -> pb::Subgraph {
    pb::Subgraph {
        entities: sub.entities.into_iter().map(entity_to_proto).collect(),
        edges: sub.edges.into_iter().map(edge_to_proto).collect(),
    }
}

fn stats_to_proto(stats: GraphStats) -> pb::GraphStats {
    pb::GraphStats {
        revision: stats.revision,
        entities_by_kind: to_hashmap(stats.entities_by_kind),
        edges_by_relation: to_hashmap(stats.edges_by_relation),
        evidence_count: stats.evidence_count,
    }
}

fn to_btree(map: HashMap<String, String>) -> BTreeMap<String, String> {
    map.into_iter().collect()
}

fn to_hashmap<V>(map: BTreeMap<String, V>) -> HashMap<String, V> {
    map.into_iter().collect()
}

fn confidence_to_proto(confidence: Confidence) -> pb::Confidence {
    match confidence {
        Confidence::Low => pb::Confidence::Low,
        Confidence::Medium => pb::Confidence::Medium,
        Confidence::High => pb::Confidence::High,
    }
}

fn confidence_from_proto(raw: i32) -> Result<Confidence, Status> {
    match pb::Confidence::try_from(raw) {
        Ok(pb::Confidence::Low) => Ok(Confidence::Low),
        Ok(pb::Confidence::Medium) => Ok(Confidence::Medium),
        Ok(pb::Confidence::High) => Ok(Confidence::High),
        Ok(pb::Confidence::Unspecified) | Err(_) => Err(Status::invalid_argument(format!(
            "invalid Confidence: {raw}"
        ))),
    }
}

fn direction_to_proto(direction: Direction) -> pb::Direction {
    match direction {
        Direction::Outgoing => pb::Direction::Outgoing,
        Direction::Incoming => pb::Direction::Incoming,
        Direction::Both => pb::Direction::Both,
    }
}

fn direction_from_proto(raw: i32) -> Result<Direction, Status> {
    match pb::Direction::try_from(raw) {
        Ok(pb::Direction::Outgoing) => Ok(Direction::Outgoing),
        Ok(pb::Direction::Incoming) => Ok(Direction::Incoming),
        Ok(pb::Direction::Both) => Ok(Direction::Both),
        Ok(pb::Direction::Unspecified) | Err(_) => Err(Status::invalid_argument(format!(
            "invalid Direction: {raw}"
        ))),
    }
}

// Passed directly as a function item to `Result::map_err`.
#[allow(clippy::needless_pass_by_value)]
fn status_from_error(error: GraphError) -> Status {
    match &error {
        GraphError::InvalidEntityId { .. }
        | GraphError::InvalidKind { .. }
        | GraphError::InvalidRelation { .. }
        | GraphError::InvalidQuery(_) => Status::invalid_argument(error.to_string()),
        GraphError::NotFound(_) => Status::not_found(error.to_string()),
        GraphError::UnsupportedSchema(_)
        | GraphError::Sqlite(_)
        | GraphError::Json(_)
        | GraphError::Io { .. }
        | GraphError::Poisoned => Status::internal(error.to_string()),
    }
}
