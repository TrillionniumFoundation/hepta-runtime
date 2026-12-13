    #[tool(
        title = "Preview a pinned offline calibration in an isolated fixture",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        ),
        description = "Read a receipt for one process-bound offline plan. No arbitrary parameters, artifacts, model activation or remote worker."
    )]
    async fn weight_space_preview(
        &self,
        Parameters(request): Parameters<super::wsp16_isolated::Request>,
    ) -> Result<String,String>{
        super::wsp16_isolated::dispatch(request).await
    }
