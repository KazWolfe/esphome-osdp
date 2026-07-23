# OSDP Reader Card Field State Model

Generally, the state machine for readers can be described through the following
diagram:

```mermaid
flowchart LR
    subgraph TransparentMode [Transparent Mode]
        direction TB

        TRS_Start@{ shape: sm-circ, label: "Small start" }
        TRS_OpenSession(Open Transparent Session)
        TRS_POLL_Search(Call <code>osdp_POLL</code>)
        TRS_DiscoverAID(Discover Known AppIDs)
        TRS_RunAppLogic[[Run AID-Specific Logic]]
        TRS_Exception[/<b><u>EXCEPTION:</u></b>\nTwo failed APDUs/]
        TRS_Stop([Finish Transparent Mode])

        subgraph TRS_KeepAliveLoop [Keepalive Loop]
            TRS_POLL_KeepAlive(Call <code>osdp_POLL</code>)
            TRS_APDU_Ping(Probe Dummy APDU\nor Call CARD_SCAN)
        end

        TRS_Start --> TRS_OpenSession
        TRS_OpenSession --> TRS_POLL_Search
        TRS_POLL_Search -- No Card Detected --> TRS_Stop
        TRS_POLL_Search -- Card Detected --> TRS_DiscoverAID

        TRS_DiscoverAID -- No AppID Detected --> TRS_POLL_KeepAlive
        TRS_DiscoverAID -- Known AID Found --> TRS_RunAppLogic
        TRS_RunAppLogic --> TRS_POLL_KeepAlive

        %% Begin Keepalive Loop
        TRS_POLL_KeepAlive -- Card Detected --> TRS_APDU_Ping
        TRS_APDU_Ping -- Card Responsive --> TRS_POLL_KeepAlive
        TRS_KeepAliveLoop -- Card Lost ---> TRS_Stop
        %% End Keepalive Loop
        
        TRS_Exception --> TRS_Stop
    end

    subgraph NormalMode [Normal Mode]
        NM_Start@{ shape: sm-circ, label: "Small start" }
        NM_POLL_Search(Call <code>osdp_POLL</code>)
        NM_CheckSameCard@{ shape: diamond, label: "Is last seen card?" }
        NM_ClearSavedCard@{ shape: bow-rect, label: "Clear Saved Card" }
        NM_RecordCard@{ shape: bow-rect, label: "Record Card Info" }
        NM_RunAuthFlow[[Run Card Auth Flow]]

        subgraph NM_KeepAliveLoop [Keepalive Loop]
            NM_POLL_Keepalive(Call <code>osdp_POLL</code>)
            NM_Keepalive_CheckSameCard@{ shape: diamond, label: "Is last seen card?" }
        end

        NM_Finish([Finish])

        NM_Start --> NM_POLL_Search
        NM_POLL_Search -- Card Found --> NM_CheckSameCard 
        NM_POLL_Search -- Card Not Found ---> NM_ClearSavedCard
        NM_ClearSavedCard --> NM_Finish

        NM_CheckSameCard -- Same Card --> NM_Finish
        NM_CheckSameCard -- Different Card --> NM_RecordCard
        
        NM_RecordCard --> NM_RunAuthFlow

        NM_RunAuthFlow --> NM_POLL_Keepalive

        %% Begin NM Keepalive %%
        NM_POLL_Keepalive -- Card Found --> NM_Keepalive_CheckSameCard
        NM_POLL_Keepalive -- Card Not Found ---> NM_Finish

        NM_Keepalive_CheckSameCard -- Yes --> NM_POLL_Keepalive
        NM_Keepalive_CheckSameCard -- No --> NM_RecordCard
        %% End NM Keepalive %%
    end

    TransparentMode --> NormalMode
    NormalMode --> TransparentMode 
```

## Design Notes

This state diagram assumes a number of key observations:

1. **The `POLL` command is essential.** Especially for readers with keypads or
   other extras, the `POLL` command can not be skipped. If the reader isn't
   actively engaged with a card, it needs to be `POLL`ing so that the PD can
   get reports of keypresses, etc.  
2. **Not all readers will report card loss reliably.**
    1. In Transparent Mode, some (most?) readers will "lock" a `MODE(1, 1)`
       report for the remainder of the transparent session. To mitigate this, a
       reader must actively try communicating with the card by sending an APDU.
    2. In Standard Mode, readers may debounce card reads and only report them
       on the first `POLL` command. To mitigate this (especially across
       standard/transparent swaps) we need to save the read card ID.
3. **Readers may also behave helpfully.** While (2) was the observation of the
   developer of this spec, it does not mean all readers perform the same way.
   We need to be able to handle readers that don't debounce or actually can
   report when a card leaves transparency mode.
4. **Swapping is expensive.** Mode swaps are slow and expensive. If we know
   that a card with a certain technology is in the field, we should stop the
   swap logic until we believe the card to be gone.
   1. For transparent mode, this means that we should only swap away after the
      card can no longer talk to us. This *also* means that even after we're
      done with a transaction, we should keep communicating until the card is
      actually gone.
   2. For standard mode (without debounce), so long as `POLL` is reporting a
      card, we should stay in standard mode.
   3. For standard mode *with* debounce, however, we are going to be forced to
      swap away. Since we don't want to re-expose a held card, 2.2 above takes
      effect.

The state diagram also critically does *not* assume some things that may change
implementation details:

* Readers in transparent mode may support `CARD_SCAN`. If a reader has this
  method available, it should be used instead of an APDU probe for liveness
  checks. Whenever `CARD_SCAN` reports no card, we can immediately exit the
  liveness loop. Note that even in this case, we must still `POLL`. The 
  `CARD_SCAN` command *only* replaces the APDU probe. 
* Readers in transparent mode *may* also still support standard card probes. In
  this case, the entire "mode swap" behavior becomes completely unnecessary and
  everything can live within a single context.