// Must be accepted: GET-only routes need no token.
fn status_route(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "status")
        .and(warp::get())
        .and(with_rpc_state(state))
        .and_then(|_st: RpcState| async move { Ok::<_, warp::Rejection>(warp::reply::json(&())) })
}
