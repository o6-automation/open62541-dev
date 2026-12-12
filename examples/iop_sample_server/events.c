/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/* Events and Alarms & Conditions below SampleServer/Events and
 * SampleServer/Alarms. Besides these, the server emits the standard events:
 * GeneralModelChangeEvent, SemanticChangeEvent and the audit events (for
 * example of the RoleSet and the SecureChannels). */

#include <open62541/server.h>

#include <math.h>
#include <stdio.h>
#include <string.h>

#include "sample_server.h"

#define SAMPLE_EVENTTYPE          4001
#define SAMPLE_EVENTTYPE_COUNTER  4002
#define SAMPLE_EVENTTYPE_TEXT     4003
#define SAMPLE_EVENTTYPE_VALUE    4004

static UA_UInt32 eventCounter = 0;

/**
 * Events
 * ^^^^^^
 * - SampleEventType (``ns=2;i=4001``, subtype of BaseEventType) with the
 *   mandatory Properties Counter (UInt32, ``ns=2;i=4002``), Text (String,
 *   ``ns=2;i=4003``) and Value (Double, ``ns=2;i=4004``).
 * - ``Events.EventSource`` is an EventNotifier and a notifier of the Server
 *   Object, so subscribers of the Server Object receive its events too.
 * - A periodic event every EventInterval (default 5 s, ``--event-interval``).
 *   The severity cycles through 100, 300, 500, 700 and 900.
 * - GenerateEvents(Count 1..1000, Severity 1..1000, Message) emits events on
 *   demand.
 * - ``Events.EventInterval`` (Duration, writable) changes the interval at
 *   runtime, 0 stops the periodic events. */

static UA_StatusCode
addEventTypeProperty(UA_UInt32 id, const char *name, const UA_DataType *type) {
    const UA_NodeId propertyId = UA_NODEID_NUMERIC(sample.ns, id);
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)name);
    attr.dataType = type->typeId;
    attr.valueRank = UA_VALUERANK_SCALAR;
    UA_StatusCode res =
        UA_Server_addVariableNode(sample.server, propertyId,
                                  UA_NODEID_NUMERIC(sample.ns, SAMPLE_EVENTTYPE),
                                  UA_NS0ID(HASPROPERTY),
                                  UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name),
                                  UA_NS0ID(PROPERTYTYPE), attr, NULL, NULL);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    return UA_Server_addReference(sample.server, propertyId,
                                  UA_NS0ID(HASMODELLINGRULE),
                                  UA_EXPANDEDNODEID_NUMERIC(0, UA_NS0ID_MODELLINGRULE_MANDATORY),
                                  true);
}

static UA_StatusCode
addEventType(void) {
    UA_ObjectTypeAttributes attr = UA_ObjectTypeAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", "SampleEventType");
    attr.description = UA_LOCALIZEDTEXT("en-US", "Event of the sample server");
    UA_StatusCode res =
        UA_Server_addObjectTypeNode(sample.server,
                                    UA_NODEID_NUMERIC(sample.ns, SAMPLE_EVENTTYPE),
                                    UA_NS0ID(BASEEVENTTYPE), UA_NS0ID(HASSUBTYPE),
                                    UA_QUALIFIEDNAME(sample.ns, "SampleEventType"),
                                    attr, NULL, NULL);
    res |= addEventTypeProperty(SAMPLE_EVENTTYPE_COUNTER, "Counter",
                                &UA_TYPES[UA_TYPES_UINT32]);
    res |= addEventTypeProperty(SAMPLE_EVENTTYPE_TEXT, "Text",
                                &UA_TYPES[UA_TYPES_STRING]);
    res |= addEventTypeProperty(SAMPLE_EVENTTYPE_VALUE, "Value",
                                &UA_TYPES[UA_TYPES_DOUBLE]);
    return res;
}

UA_StatusCode
sample_generateEvent(UA_UInt16 severity, const char *message) {
    eventCounter++;
    UA_String text = UA_STRING((char*)(uintptr_t)message);
    UA_String sourceName = UA_STRING("EventSource");
    UA_Double value = 100.0 * sin((UA_Double)eventCounter / 10.0);

    /* The key namespace is the default for the path elements */
    UA_KeyValueMap fields = UA_KEYVALUEMAP_NULL;
    UA_KeyValueMap_setScalar(&fields, UA_QUALIFIEDNAME(sample.ns, "/Counter"),
                             &eventCounter, &UA_TYPES[UA_TYPES_UINT32]);
    UA_KeyValueMap_setScalar(&fields, UA_QUALIFIEDNAME(sample.ns, "/Text"),
                             &text, &UA_TYPES[UA_TYPES_STRING]);
    UA_KeyValueMap_setScalar(&fields, UA_QUALIFIEDNAME(sample.ns, "/Value"),
                             &value, &UA_TYPES[UA_TYPES_DOUBLE]);
    UA_KeyValueMap_setScalar(&fields, UA_QUALIFIEDNAME(0, "/SourceName"),
                             &sourceName, &UA_TYPES[UA_TYPES_STRING]);

    UA_LocalizedText eventMessage = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)message);
    UA_StatusCode res =
        UA_Server_createEvent(sample.server, sampleId("Events.EventSource"),
                              UA_NODEID_NUMERIC(sample.ns, SAMPLE_EVENTTYPE),
                              severity, eventMessage, &fields, NULL, NULL);
    UA_KeyValueMap_clear(&fields);
    return res;
}

static void
periodicEvent(UA_Server *server, void *data) {
    /* Cycle through the severity ranges of Part 5 */
    static const UA_UInt16 severities[] = {100, 300, 500, 700, 900};
    UA_UInt16 severity = severities[eventCounter % 5];
    char message[64];
    snprintf(message, sizeof(message), "Periodic event %u", (unsigned)eventCounter + 1);
    sample_generateEvent(severity, message);
}

static void
setEventInterval(UA_Server *server, const UA_NodeId *sessionId,
                 void *sessionContext, const UA_NodeId *nodeId,
                 void *nodeContext, const UA_NumericRange *range,
                 const UA_DataValue *data) {
    /* The Write service retypes a Double to the Duration of the Variable */
    if(!data->hasValue || !UA_Variant_isScalar(&data->value) || !data->value.type ||
       data->value.type->typeKind != UA_DATATYPEKIND_DOUBLE)
        return;
    sample.eventInterval = *(UA_Double*)data->value.data;
    if(sample.eventCallbackId != 0) {
        UA_Server_removeCallback(server, sample.eventCallbackId);
        sample.eventCallbackId = 0;
    }
    /* An interval of zero disables the periodic events */
    if(sample.eventInterval >= 10.0)
        UA_Server_addRepeatedCallback(server, periodicEvent, NULL,
                                      sample.eventInterval, &sample.eventCallbackId);
}

static UA_StatusCode
generateEventsCallback(UA_Server *server, const UA_NodeId *sessionId,
                       void *sessionContext, const UA_NodeId *methodId,
                       void *methodContext, const UA_NodeId *objectId,
                       void *objectContext, size_t inputSize,
                       const UA_Variant *input, size_t outputSize,
                       UA_Variant *output) {
    UA_UInt32 count = *(UA_UInt32*)input[0].data;
    UA_UInt16 severity = *(UA_UInt16*)input[1].data;
    UA_String *text = (UA_String*)input[2].data;
    if(count == 0 || count > 1000 || severity == 0 || severity > 1000)
        return UA_STATUSCODE_BADOUTOFRANGE;

    char message[256];
    snprintf(message, sizeof(message), "%.*s", (int)text->length,
             (const char*)text->data);
    for(UA_UInt32 i = 0; i < count; i++) {
        UA_StatusCode res = sample_generateEvent(severity, message);
        if(res != UA_STATUSCODE_GOOD)
            return res;
    }
    return UA_STATUSCODE_GOOD;
}

UA_StatusCode
sample_addEvents(void) {
    UA_Server *server = sample.server;
    UA_StatusCode res = sample_addFolder("Events", "Events", sampleId("SampleServer"));
    res |= addEventType();

    /* The EventSource is below the Server Object in the notifier hierarchy */
    UA_ObjectAttributes oattr = UA_ObjectAttributes_default;
    oattr.displayName = UA_LOCALIZEDTEXT("en-US", "EventSource");
    oattr.eventNotifier = UA_EVENTNOTIFIER_SUBSCRIBE_TO_EVENT;
    res |= UA_Server_addObjectNode(server, sampleId("Events.EventSource"),
                                   sampleId("Events"), UA_NS0ID(ORGANIZES),
                                   UA_QUALIFIEDNAME(sample.ns, "EventSource"),
                                   UA_NS0ID(BASEOBJECTTYPE), oattr, NULL, NULL);
    res |= UA_Server_addReference(server, UA_NS0ID(SERVER), UA_NS0ID(HASNOTIFIER),
                                  UA_EXPANDEDNODEID_STRING(sample.ns,
                                                           "Events.EventSource"),
                                  true);

    /* GenerateEvents(Count, Severity, Message) */
    UA_Argument in[3];
    for(size_t i = 0; i < 3; i++)
        UA_Argument_init(&in[i]);
    in[0].name = UA_STRING("Count");
    in[0].description = UA_LOCALIZEDTEXT("en-US", "Number of events (1..1000)");
    in[0].dataType = UA_TYPES[UA_TYPES_UINT32].typeId;
    in[0].valueRank = UA_VALUERANK_SCALAR;
    in[1].name = UA_STRING("Severity");
    in[1].description = UA_LOCALIZEDTEXT("en-US", "Severity (1..1000)");
    in[1].dataType = UA_TYPES[UA_TYPES_UINT16].typeId;
    in[1].valueRank = UA_VALUERANK_SCALAR;
    in[2].name = UA_STRING("Message");
    in[2].description = UA_LOCALIZEDTEXT("en-US", "Message of the events");
    in[2].dataType = UA_TYPES[UA_TYPES_STRING].typeId;
    in[2].valueRank = UA_VALUERANK_SCALAR;
    UA_MethodAttributes mattr = UA_MethodAttributes_default;
    mattr.displayName = UA_LOCALIZEDTEXT("en-US", "GenerateEvents");
    mattr.description =
        UA_LOCALIZEDTEXT("en-US", "Emits SampleEventType events from the EventSource");
    mattr.executable = true;
    mattr.userExecutable = true;
    res |= UA_Server_addMethodNode(server, sampleId("Events.EventSource.GenerateEvents"),
                                   sampleId("Events.EventSource"), UA_NS0ID(HASCOMPONENT),
                                   UA_QUALIFIEDNAME(sample.ns, "GenerateEvents"),
                                   mattr, generateEventsCallback, 3, in, 0, NULL,
                                   NULL, NULL);

    /* Interval of the periodic events. Zero disables them. */
    UA_VariableAttributes vattr = UA_VariableAttributes_default;
    vattr.displayName = UA_LOCALIZEDTEXT("en-US", "EventInterval");
    vattr.dataType = UA_NS0ID(DURATION);
    vattr.accessLevel = SAMPLE_ACCESSLEVEL_RW;
    UA_Variant_setScalar(&vattr.value, &sample.eventInterval, &UA_TYPES[UA_TYPES_DOUBLE]);
    res |= UA_Server_addVariableNode(server, sampleId("Events.EventInterval"),
                                     sampleId("Events"), UA_NS0ID(ORGANIZES),
                                     UA_QUALIFIEDNAME(sample.ns, "EventInterval"),
                                     UA_NS0ID(BASEDATAVARIABLETYPE), vattr, NULL, NULL);
    UA_ValueSourceNotifications notifications = {NULL, setEventInterval};
    res |= UA_Server_setVariableNode_internalValueSource(
        server, sampleId("Events.EventInterval"), NULL, &notifications);
    if(sample.eventInterval >= 10.0)
        res |= UA_Server_addRepeatedCallback(server, periodicEvent, NULL,
                                             sample.eventInterval,
                                             &sample.eventCallbackId);

    /* The Alarms & Conditions driver. The conditions are created after the
     * server has started the driver. */
    sample.acDriver = UA_AlarmsConditionsDriver(UA_KEYVALUEMAP_NULL);
    if(!sample.acDriver)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    UA_StatusCode driverRes = UA_Server_addDriver(server, &sample.acDriver->drv);
    if(driverRes != UA_STATUSCODE_GOOD) {
        sample.acDriver->drv.free(&sample.acDriver->drv);
        sample.acDriver = NULL;
        return driverRes;
    }
    return res;
}

/**
 * Alarms & Conditions
 * ^^^^^^^^^^^^^^^^^^^
 * The ConditionSource is the Tank (``ns=2;s=Alarms.Tank``), an EventNotifier
 * below the Server Object, with the Variables:
 *
 * - Level (Double): a triangle between 0 and 100 with a period of two minutes
 *   while Simulated is true. Write it when Simulated is false.
 * - Simulated (Boolean): false uses the written Level
 * - OverflowSwitch (Boolean): drives the OverflowAlarm
 * - OverflowNormalState (Boolean, false): the NormalState of the OverflowAlarm
 *
 * The conditions are components of the Tank (``2:LevelAlarm``,
 * ``2:OverflowAlarm``):
 *
 * - LevelAlarm (ExclusiveLevelAlarmType): limits HighHigh 90, High 80, Low 20
 *   and LowLow 10. Severity 800 at HighHigh/LowLow, 500 at High/Low.
 * - OverflowAlarm (OffNormalAlarmType): active while OverflowSwitch is true,
 *   severity 900.
 *
 * Both are enabled at startup and evaluated every second. They support
 * Enable, Disable, Acknowledge, Confirm, AddComment and ConditionRefresh.
 * Retain is true while a condition is active or not acknowledged. */

typedef struct {
    UA_NodeId conditionId;
    UA_Boolean active;
    UA_Boolean acked;
} SampleAlarm;

static SampleAlarm levelAlarm;
static SampleAlarm overflowAlarm;
static UA_UInt64 alarmCallbackId = 0;

static SampleAlarm *
findAlarm(const UA_NodeId *condition) {
    if(UA_NodeId_equal(condition, &levelAlarm.conditionId))
        return &levelAlarm;
    if(UA_NodeId_equal(condition, &overflowAlarm.conditionId))
        return &overflowAlarm;
    return NULL;
}

static UA_StatusCode
setField(const UA_NodeId condition, const char *field, const void *value,
         const UA_DataType *type) {
    UA_Variant v;
    UA_Variant_setScalar(&v, (void*)(uintptr_t)value, type);
    return sample.acDriver->setConditionField(sample.acDriver, condition, &v,
                                              UA_QUALIFIEDNAME(0, (char*)(uintptr_t)field));
}

static UA_StatusCode
setStateId(const UA_NodeId condition, const char *state, UA_Boolean id) {
    UA_Variant v;
    UA_Variant_setScalar(&v, &id, &UA_TYPES[UA_TYPES_BOOLEAN]);
    return sample.acDriver->
        setConditionVariableFieldProperty(sample.acDriver, condition, &v,
                                          UA_QUALIFIEDNAME(0, (char*)(uintptr_t)state),
                                          UA_QUALIFIEDNAME(0, "Id"));
}

/* Retain is true while the alarm is active or not acknowledged */
static UA_StatusCode
enteringAckedState(UA_Server *server, const UA_NodeId *condition) {
    SampleAlarm *alarm = findAlarm(condition);
    if(!alarm)
        return UA_STATUSCODE_GOOD;
    alarm->acked = true;
    UA_Boolean retain = alarm->active;
    return setField(*condition, "Retain", &retain, &UA_TYPES[UA_TYPES_BOOLEAN]);
}

static void
updateAlarm(SampleAlarm *alarm, UA_Boolean active, UA_UInt16 severity,
            const char *message) {
    const UA_NodeId source = sampleId("Alarms.Tank");
    UA_LocalizedText text = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)message);
    UA_DateTime now = UA_DateTime_now();
    setField(alarm->conditionId, "Message", &text, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    setField(alarm->conditionId, "Severity", &severity, &UA_TYPES[UA_TYPES_UINT16]);
    setField(alarm->conditionId, "Time", &now, &UA_TYPES[UA_TYPES_DATETIME]);

    if(active == alarm->active) {
        /* Report the changed severity or message of an active alarm */
        if(active)
            sample.acDriver->triggerConditionEvent(sample.acDriver, alarm->conditionId,
                                                   source, NULL);
        return;
    }

    alarm->active = active;
    UA_Boolean retain = active || !alarm->acked;
    setField(alarm->conditionId, "Retain", &retain, &UA_TYPES[UA_TYPES_BOOLEAN]);
    if(active) {
        /* Becoming active sets AckedState and ConfirmedState to false and
         * emits the event */
        alarm->acked = false;
        setStateId(alarm->conditionId, "ActiveState", true);
    } else {
        setStateId(alarm->conditionId, "ActiveState", false);
        sample.acDriver->triggerConditionEvent(sample.acDriver, alarm->conditionId,
                                               source, NULL);
    }
    UA_LOG_INFO(UA_Server_getConfig(sample.server)->logging, UA_LOGCATEGORY_APPLICATION,
                "Alarm: %s", message);
}

/* Evaluate the alarms from the Tank Variables every second */
static void
alarmCallback(UA_Server *server, void *data) {
    UA_Variant v;
    UA_Boolean simulated = true;
    if(UA_Server_readValue(server, sampleId("Alarms.Tank.Simulated"), &v) ==
       UA_STATUSCODE_GOOD) {
        if(UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_BOOLEAN]))
            simulated = *(UA_Boolean*)v.data;
        UA_Variant_clear(&v);
    }

    /* The simulated level is a triangle between 0 and 100 with a period of
     * two minutes */
    UA_Double level = 50.0;
    if(simulated) {
        UA_Double t = (UA_Double)UA_DateTime_now() / (UA_Double)UA_DATETIME_SEC;
        UA_Double phase = fmod(t, 120.0) / 120.0;
        level = (phase < 0.5) ? 200.0 * phase : 200.0 * (1.0 - phase);
        UA_Variant_setScalar(&v, &level, &UA_TYPES[UA_TYPES_DOUBLE]);
        UA_Server_writeValue(server, sampleId("Alarms.Tank.Level"), v);
    } else if(UA_Server_readValue(server, sampleId("Alarms.Tank.Level"), &v) ==
              UA_STATUSCODE_GOOD) {
        if(UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_DOUBLE]))
            level = *(UA_Double*)v.data;
        UA_Variant_clear(&v);
    }

    /* ExclusiveLevelAlarm: HighHigh 90, High 80, Low 20, LowLow 10 */
    sample.acDriver->setLimitState(sample.acDriver, levelAlarm.conditionId, level);
    char message[64];
    if(level >= 90.0 || level <= 10.0) {
        snprintf(message, sizeof(message), "Tank level %s: %.1f",
                 level >= 90.0 ? "HighHigh" : "LowLow", level);
        updateAlarm(&levelAlarm, true, 800, message);
    } else if(level >= 80.0 || level <= 20.0) {
        snprintf(message, sizeof(message), "Tank level %s: %.1f",
                 level >= 80.0 ? "High" : "Low", level);
        updateAlarm(&levelAlarm, true, 500, message);
    } else if(levelAlarm.active) {
        snprintf(message, sizeof(message), "Tank level normal: %.1f", level);
        updateAlarm(&levelAlarm, false, 100, message);
    }

    /* OffNormalAlarm follows the OverflowSwitch */
    UA_Boolean overflow = false;
    if(UA_Server_readValue(server, sampleId("Alarms.Tank.OverflowSwitch"), &v) ==
       UA_STATUSCODE_GOOD) {
        if(UA_Variant_hasScalarType(&v, &UA_TYPES[UA_TYPES_BOOLEAN]))
            overflow = *(UA_Boolean*)v.data;
        UA_Variant_clear(&v);
    }
    if(overflow != overflowAlarm.active)
        updateAlarm(&overflowAlarm, overflow, 900,
                    overflow ? "Tank overflow" : "Tank overflow cleared");
}

static UA_StatusCode
addTankVariable(const char *id, const char *name, const void *value,
                const UA_DataType *type) {
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)name);
    attr.dataType = type->typeId;
    attr.accessLevel = SAMPLE_ACCESSLEVEL_RW;
    UA_Variant_setScalar(&attr.value, (void*)(uintptr_t)value, type);
    return UA_Server_addVariableNode(sample.server, sampleId(id), sampleId("Alarms.Tank"),
                                     UA_NS0ID(HASCOMPONENT),
                                     UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name),
                                     UA_NS0ID(BASEDATAVARIABLETYPE), attr, NULL, NULL);
}

static UA_StatusCode
createAlarm(SampleAlarm *alarm, const UA_NodeId type, const char *name) {
    UA_AlarmConditionsDriver *d = sample.acDriver;
    const UA_NodeId source = sampleId("Alarms.Tank");
    UA_StatusCode res =
        d->createCondition(d, UA_NODEID_NUMERIC(sample.ns, 0), type,
                           UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name),
                           source, UA_NS0ID(HASCOMPONENT), &alarm->conditionId);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    alarm->active = false;
    alarm->acked = true;

    /* The alarms are enabled from the start */
    UA_Boolean retain = false;
    res |= setField(alarm->conditionId, "Retain", &retain, &UA_TYPES[UA_TYPES_BOOLEAN]);
    res |= setStateId(alarm->conditionId, "EnabledState", true);
    UA_NodeId input = sampleId("Alarms.Tank.Level");
    res |= UA_Server_writeObjectProperty_scalar(sample.server, alarm->conditionId,
                                                UA_QUALIFIEDNAME(0, "InputNode"),
                                                &input, &UA_TYPES[UA_TYPES_NODEID]);
    res |= d->setConditionTwoStateVariableCallback(d, alarm->conditionId, source, false,
                                                   enteringAckedState,
                                                   UA_ENTERING_ACKEDSTATE);
    return res;
}

UA_StatusCode
sample_addAlarms(void) {
    UA_Server *server = sample.server;
    if(!sample.acDriver)
        return UA_STATUSCODE_BADINTERNALERROR;

    UA_StatusCode res = sample_addFolder("Alarms", "Alarms", sampleId("SampleServer"));

    /* The Tank is the ConditionSource. It is an EventNotifier below the
     * Server Object. */
    UA_ObjectAttributes oattr = UA_ObjectAttributes_default;
    oattr.displayName = UA_LOCALIZEDTEXT("en-US", "Tank");
    oattr.eventNotifier = UA_EVENTNOTIFIER_SUBSCRIBE_TO_EVENT;
    res |= UA_Server_addObjectNode(server, sampleId("Alarms.Tank"), sampleId("Alarms"),
                                   UA_NS0ID(ORGANIZES), UA_QUALIFIEDNAME(sample.ns, "Tank"),
                                   UA_NS0ID(BASEOBJECTTYPE), oattr, NULL, NULL);
    res |= UA_Server_addReference(server, UA_NS0ID(SERVER), UA_NS0ID(HASNOTIFIER),
                                  UA_EXPANDEDNODEID_STRING(sample.ns, "Alarms.Tank"),
                                  true);

    UA_Double level = 50.0;
    UA_Boolean off = false, on = true;
    res |= addTankVariable("Alarms.Tank.Level", "Level", &level, &UA_TYPES[UA_TYPES_DOUBLE]);
    res |= addTankVariable("Alarms.Tank.Simulated", "Simulated", &on,
                           &UA_TYPES[UA_TYPES_BOOLEAN]);
    res |= addTankVariable("Alarms.Tank.OverflowSwitch", "OverflowSwitch", &off,
                           &UA_TYPES[UA_TYPES_BOOLEAN]);
    res |= addTankVariable("Alarms.Tank.OverflowNormalState", "OverflowNormalState",
                           &off, &UA_TYPES[UA_TYPES_BOOLEAN]);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    res = createAlarm(&levelAlarm, UA_NS0ID(EXCLUSIVELEVELALARMTYPE), "LevelAlarm");
    if(res != UA_STATUSCODE_GOOD)
        return res;
    const char *limits[4] = {"HighHighLimit", "HighLimit", "LowLimit", "LowLowLimit"};
    const UA_Double limitValues[4] = {90.0, 80.0, 20.0, 10.0};
    for(size_t i = 0; i < 4; i++) {
        const UA_QualifiedName limit = UA_QUALIFIEDNAME(0, (char*)(uintptr_t)limits[i]);
        res |= UA_Server_writeObjectProperty_scalar(server, levelAlarm.conditionId, limit,
                                                    &limitValues[i],
                                                    &UA_TYPES[UA_TYPES_DOUBLE]);
    }

    res |= createAlarm(&overflowAlarm, UA_NS0ID(OFFNORMALALARMTYPE), "OverflowAlarm");
    if(res != UA_STATUSCODE_GOOD)
        return res;
    UA_NodeId overflowInput = sampleId("Alarms.Tank.OverflowSwitch");
    res |= UA_Server_writeObjectProperty_scalar(server, overflowAlarm.conditionId,
                                                UA_QUALIFIEDNAME(0, "InputNode"),
                                                &overflowInput, &UA_TYPES[UA_TYPES_NODEID]);
    /* The alarm is active while the InputNode differs from the NormalState */
    UA_NodeId normalState = sampleId("Alarms.Tank.OverflowNormalState");
    res |= UA_Server_writeObjectProperty_scalar(server, overflowAlarm.conditionId,
                                                UA_QUALIFIEDNAME(0, "NormalState"),
                                                &normalState, &UA_TYPES[UA_TYPES_NODEID]);

    res |= UA_Server_addRepeatedCallback(server, alarmCallback, NULL, 1000.0,
                                         &alarmCallbackId);
    return res;
}
