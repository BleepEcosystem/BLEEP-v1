// Must be rejected: a `let` route that accepts a write without auth.
fn group_routes(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    let wipe = warp::path!("rpc" / "wipe")
        .and(warp::post())
        .and(with_rpc_state(state.clone()))
        .and_then(|_st: RpcState| async move { Ok::<_, warp::Rejection>(warp::reply::json(&())) });
    let read = warp::path!("rpc" / "read").and(warp::get());
    wipe.or(read)
}
