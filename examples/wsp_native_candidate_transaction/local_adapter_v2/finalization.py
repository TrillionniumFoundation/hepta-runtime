"""Keep the native lease open until publication; never edit after COMPLETE."""
from support import FinalizationFailure


def finish_transaction(lease, journal):
    try:
        lease.retain_control()
        return journal.finish(lease.result)
    except BaseException as error:
        details = lease.finalization_failed(error)
        if details.get("original_complete") is not None:
            return dict(details["original_complete"], finalization_warning=details["error"],
                        resolved_original_complete_after_exception=True)
        raise FinalizationFailure(details) from error
    finally:
        lease.close()
