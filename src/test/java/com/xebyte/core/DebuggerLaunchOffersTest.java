package com.xebyte.core;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

import java.util.List;
import java.util.Map;

import org.junit.Test;

import ghidra.debug.api.tracermi.TraceRmiLaunchOffer;

public class DebuggerLaunchOffersTest {
    @Test
    public void listsCompactOffersAndReturnsParametersOnlyForSelectedOffer() {
        TraceRmiLaunchOffer first = mock(TraceRmiLaunchOffer.class);
        TraceRmiLaunchOffer second = mock(TraceRmiLaunchOffer.class);
        when(first.getTitle()).thenReturn("First");
        when(first.getConfigName()).thenReturn("first");
        when(second.getTitle()).thenReturn("Second");
        when(second.getConfigName()).thenReturn("second");
        when(second.getParameters()).thenReturn(Map.of());
        when(second.requiresImage()).thenReturn(true);
        when(second.supportsImage()).thenReturn(true);
        DebuggerService service = new DebuggerService(null, null, null);
        List<TraceRmiLaunchOffer> offers = List.of(first, second);

        assertEquals("[{\"title\":\"First\",\"config_name\":\"first\"},{\"title\":\"Second\",\"config_name\":\"second\"}]",
            service.launchOfferResponse(offers, "").toJson());
        String detailed = "[{\"title\":\"Second\",\"config_name\":\"second\",\"requires_image\":true,\"supports_image\":true,\"parameters\":[]}]";
        assertEquals(detailed, service.launchOfferResponse(offers, "SECOND").toJson());
        assertEquals(detailed, service.launchOfferResponse(offers, "eco").toJson());
        assertEquals(detailed, service.launchOfferResponse(offers, " Second ").toJson());
        assertTrue(service.launchOfferResponse(offers, "s") instanceof Response.Err);
        assertTrue(service.launchOfferResponse(offers, "s").toJson().contains("Second (second)"));
        assertTrue(service.launchOfferResponse(offers, "missing") instanceof Response.Err);
        assertTrue(service.launchOfferResponse(offers, "missing").toJson().contains("First (first)"));
    }
}
