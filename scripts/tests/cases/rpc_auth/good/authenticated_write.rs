// Must be accepted: the mutating route carries an authorization filter.
fn transfer_route(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "transfer")
        .and(warp::post())
        .and(limited_json_body::<TransferReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::SubmitTransaction),
        ))
        .and_then(|req: TransferReq, _claims: SessionClaims| async move {
            Ok::<_, warp::Rejection>(warp::reply::json(&req))
        })
}
