/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/* Methods below SampleServer/Methods (``ns=2;s=Methods.<Name>``):
 *
 * ============  ==========================  =====================  ===========================
 * Method        Input                       Output                 Behavior
 * ============  ==========================  =====================  ===========================
 * Hello         Name (String)               Greeting (String)      "Hello <Name>"
 * Add           A, B (Double)               Sum (Double)           A + B
 * Multiply      A, B (Int32)                Product (Int32)        Bad_OutOfRange on overflow
 * Echo          Value (BaseDataType, any)   Value                  returns the input
 * NoArguments
 * InputOnly     Text (String)                                      logs the text
 * OutputOnly                                Now (DateTime),
 *                                           CallCount (UInt32)
 * ArraySum      Values (Double[])           Sum (Double)
 * ReverseArray  Values (Int32[])            Reversed (Int32[])
 * ScalePoint    Point (SamplePoint),        Scaled (SamplePoint)   custom structure arguments
 *               Factor (Double)
 * Fail          StatusCode (StatusCode)                            returns it as the result
 * LongRunning   Duration (UInt32, ms)       Result (String)        completes asynchronously
 * ============  ==========================  =====================  ===========================
 *
 * The server checks the input arguments against the InputArguments Property
 * before a callback is called. Further Methods: GenerateEvents (events.c) and
 * OperatorCommand (extras.c). */

#include <open62541/server.h>

#include <stdio.h>
#include <string.h>

#include "sample_server.h"

static UA_UInt32 callCount = 0;

/* The layout of the SamplePoint custom DataType (three Doubles) */
typedef struct {
    UA_Double x;
    UA_Double y;
    UA_Double z;
} SamplePoint;

static UA_Argument
argument(const char *name, const char *description, const UA_NodeId dataType,
         UA_Int32 valueRank) {
    UA_Argument a;
    UA_Argument_init(&a);
    a.name = UA_STRING((char*)(uintptr_t)name);
    a.description = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)description);
    a.dataType = dataType;
    a.valueRank = valueRank;
    return a;
}

static UA_StatusCode
addMethod(const char *id, const char *name, const char *description,
          UA_MethodCallback callback, size_t inputSize, const UA_Argument *input,
          size_t outputSize, const UA_Argument *output) {
    UA_MethodAttributes attr = UA_MethodAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)name);
    attr.description = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)description);
    attr.executable = true;
    attr.userExecutable = true;
    return UA_Server_addMethodNode(sample.server, sampleId(id), sampleId("Methods"),
                                   UA_NS0ID(HASCOMPONENT),
                                   UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name),
                                   attr, callback, inputSize, input,
                                   outputSize, output, NULL, NULL);
}

static void
logCall(const char *method) {
    callCount++;
    UA_LOG_DEBUG(UA_Server_getConfig(sample.server)->logging, UA_LOGCATEGORY_APPLICATION,
                 "Method %s called (call %u)", method, (unsigned)callCount);
}

static UA_StatusCode
helloCallback(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
              const UA_NodeId *methodId, void *methodContext,
              const UA_NodeId *objectId, void *objectContext,
              size_t inputSize, const UA_Variant *input,
              size_t outputSize, UA_Variant *output) {
    logCall("Hello");
    UA_String greeting = UA_STRING_NULL;
    UA_String_format(&greeting, "Hello %S", *(UA_String*)input[0].data);
    UA_StatusCode res =
        UA_Variant_setScalarCopy(output, &greeting, &UA_TYPES[UA_TYPES_STRING]);
    UA_String_clear(&greeting);
    return res;
}

static UA_StatusCode
addCallback(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
            const UA_NodeId *methodId, void *methodContext,
            const UA_NodeId *objectId, void *objectContext,
            size_t inputSize, const UA_Variant *input,
            size_t outputSize, UA_Variant *output) {
    logCall("Add");
    UA_Double sum = *(UA_Double*)input[0].data + *(UA_Double*)input[1].data;
    return UA_Variant_setScalarCopy(output, &sum, &UA_TYPES[UA_TYPES_DOUBLE]);
}

static UA_StatusCode
multiplyCallback(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
                 const UA_NodeId *methodId, void *methodContext,
                 const UA_NodeId *objectId, void *objectContext,
                 size_t inputSize, const UA_Variant *input,
                 size_t outputSize, UA_Variant *output) {
    logCall("Multiply");
    UA_Int64 product = (UA_Int64)*(UA_Int32*)input[0].data *
                       (UA_Int64)*(UA_Int32*)input[1].data;
    if(product > UA_INT32_MAX || product < UA_INT32_MIN)
        return UA_STATUSCODE_BADOUTOFRANGE;
    UA_Int32 result = (UA_Int32)product;
    return UA_Variant_setScalarCopy(output, &result, &UA_TYPES[UA_TYPES_INT32]);
}

static UA_StatusCode
echoCallback(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
             const UA_NodeId *methodId, void *methodContext,
             const UA_NodeId *objectId, void *objectContext,
             size_t inputSize, const UA_Variant *input,
             size_t outputSize, UA_Variant *output) {
    logCall("Echo");
    return UA_Variant_copy(&input[0], &output[0]);
}

static UA_StatusCode
noArgumentsCallback(UA_Server *server, const UA_NodeId *sessionId,
                    void *sessionContext, const UA_NodeId *methodId,
                    void *methodContext, const UA_NodeId *objectId,
                    void *objectContext, size_t inputSize, const UA_Variant *input,
                    size_t outputSize, UA_Variant *output) {
    logCall("NoArguments");
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
inputOnlyCallback(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
                  const UA_NodeId *methodId, void *methodContext,
                  const UA_NodeId *objectId, void *objectContext,
                  size_t inputSize, const UA_Variant *input,
                  size_t outputSize, UA_Variant *output) {
    logCall("InputOnly");
    UA_String *text = (UA_String*)input[0].data;
    UA_LOG_INFO(UA_Server_getConfig(server)->logging, UA_LOGCATEGORY_APPLICATION,
                "InputOnly: %.*s", (int)text->length, (const char*)text->data);
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
outputOnlyCallback(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
                   const UA_NodeId *methodId, void *methodContext,
                   const UA_NodeId *objectId, void *objectContext,
                   size_t inputSize, const UA_Variant *input,
                   size_t outputSize, UA_Variant *output) {
    logCall("OutputOnly");
    UA_DateTime now = UA_DateTime_now();
    UA_StatusCode res =
        UA_Variant_setScalarCopy(&output[0], &now, &UA_TYPES[UA_TYPES_DATETIME]);
    res |= UA_Variant_setScalarCopy(&output[1], &callCount, &UA_TYPES[UA_TYPES_UINT32]);
    return res;
}

static UA_StatusCode
arraySumCallback(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
                 const UA_NodeId *methodId, void *methodContext,
                 const UA_NodeId *objectId, void *objectContext,
                 size_t inputSize, const UA_Variant *input,
                 size_t outputSize, UA_Variant *output) {
    logCall("ArraySum");
    UA_Double sum = 0.0;
    const UA_Double *values = (const UA_Double*)input[0].data;
    for(size_t i = 0; i < input[0].arrayLength; i++)
        sum += values[i];
    return UA_Variant_setScalarCopy(output, &sum, &UA_TYPES[UA_TYPES_DOUBLE]);
}

static UA_StatusCode
reverseArrayCallback(UA_Server *server, const UA_NodeId *sessionId,
                     void *sessionContext, const UA_NodeId *methodId,
                     void *methodContext, const UA_NodeId *objectId,
                     void *objectContext, size_t inputSize, const UA_Variant *input,
                     size_t outputSize, UA_Variant *output) {
    logCall("ReverseArray");
    const size_t n = input[0].arrayLength;
    const UA_Int32 *in = (const UA_Int32*)input[0].data;
    UA_Int32 *reversed = (UA_Int32*)UA_Array_new(n, &UA_TYPES[UA_TYPES_INT32]);
    if(n > 0 && !reversed)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    for(size_t i = 0; i < n; i++)
        reversed[i] = in[n - 1 - i];
    UA_Variant_setArray(output, reversed, n, &UA_TYPES[UA_TYPES_INT32]);
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
scalePointCallback(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
                   const UA_NodeId *methodId, void *methodContext,
                   const UA_NodeId *objectId, void *objectContext,
                   size_t inputSize, const UA_Variant *input,
                   size_t outputSize, UA_Variant *output) {
    logCall("ScalePoint");
    const UA_DataType *pointType = input[0].type;
    if(!pointType || pointType->memSize != sizeof(SamplePoint) ||
       !UA_Variant_isScalar(&input[0]))
        return UA_STATUSCODE_BADTYPEMISMATCH;
    SamplePoint p = *(const SamplePoint*)input[0].data;
    UA_Double factor = *(UA_Double*)input[1].data;
    p.x *= factor;
    p.y *= factor;
    p.z *= factor;
    return UA_Variant_setScalarCopy(output, &p, pointType);
}

static UA_StatusCode
failCallback(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
             const UA_NodeId *methodId, void *methodContext,
             const UA_NodeId *objectId, void *objectContext,
             size_t inputSize, const UA_Variant *input,
             size_t outputSize, UA_Variant *output) {
    logCall("Fail");
    /* This code would make the server wait for an asynchronous result */
    UA_StatusCode code = *(UA_StatusCode*)input[0].data;
    if(code == UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY)
        return UA_STATUSCODE_BADINVALIDARGUMENT;
    return code;
}

/**
 * Asynchronous Method
 * ^^^^^^^^^^^^^^^^^^^
 * LongRunning returns after the requested duration (at most 60 s) without
 * blocking the server. The callback returns
 * UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY, a timed callback sets the result
 * later with UA_Server_setAsyncCallMethodResult. If the server cancels the
 * operation (the Session is closed, or asyncOperationTimeout of 120 s
 * elapses), the timed callback is removed. */

typedef struct PendingCall {
    struct PendingCall *next;
    UA_Variant *output;
    UA_UInt32 duration;
    UA_UInt64 callbackId;
} PendingCall;

static PendingCall *pendingCalls = NULL;

static void
unlinkPendingCall(PendingCall *pc) {
    for(PendingCall **p = &pendingCalls; *p; p = &(*p)->next) {
        if(*p == pc) {
            *p = pc->next;
            return;
        }
    }
}

static void
completeLongRunning(UA_Server *server, void *data) {
    PendingCall *pc = (PendingCall*)data;
    unlinkPendingCall(pc);
    UA_String result = UA_STRING_NULL;
    UA_String_format(&result, "Completed after %u ms", (unsigned)pc->duration);
    UA_Variant_setScalarCopy(pc->output, &result, &UA_TYPES[UA_TYPES_STRING]);
    UA_String_clear(&result);
    UA_Server_setAsyncCallMethodResult(server, pc->output, UA_STATUSCODE_GOOD);
    UA_free(pc);
}

static void
asyncOperationCancelled(UA_Server *server, const void *out) {
    for(PendingCall *pc = pendingCalls; pc; pc = pc->next) {
        if(pc->output != out)
            continue;
        UA_Server_removeCallback(server, pc->callbackId);
        unlinkPendingCall(pc);
        UA_free(pc);
        return;
    }
}

static UA_StatusCode
longRunningCallback(UA_Server *server, const UA_NodeId *sessionId,
                    void *sessionContext, const UA_NodeId *methodId,
                    void *methodContext, const UA_NodeId *objectId,
                    void *objectContext, size_t inputSize, const UA_Variant *input,
                    size_t outputSize, UA_Variant *output) {
    logCall("LongRunning");
    UA_UInt32 duration = *(UA_UInt32*)input[0].data;
    if(duration > 60000)
        duration = 60000;
    PendingCall *pc = (PendingCall*)UA_calloc(1, sizeof(PendingCall));
    if(!pc)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    pc->output = output;
    pc->duration = duration;
    /* Timers use the clock of the EventLoop */
    UA_EventLoop *el = UA_Server_getConfig(server)->eventLoop;
    UA_DateTime due = el->dateTime_nowMonotonic(el) +
        (UA_DateTime)duration * UA_DATETIME_MSEC;
    UA_StatusCode res =
        UA_Server_addTimedCallback(server, completeLongRunning, pc, due, &pc->callbackId);
    if(res != UA_STATUSCODE_GOOD) {
        UA_free(pc);
        return res;
    }
    pc->next = pendingCalls;
    pendingCalls = pc;
    return UA_STATUSCODE_GOODCOMPLETESASYNCHRONOUSLY;
}

UA_StatusCode
sample_addMethods(void) {
    UA_StatusCode res = sample_addFolder("Methods", "Methods", sampleId("SampleServer"));
    UA_Server_getConfig(sample.server)->asyncOperationCancelCallback =
        asyncOperationCancelled;

    const UA_NodeId stringType = UA_TYPES[UA_TYPES_STRING].typeId;
    const UA_NodeId doubleType = UA_TYPES[UA_TYPES_DOUBLE].typeId;
    const UA_NodeId int32Type = UA_TYPES[UA_TYPES_INT32].typeId;

    UA_Argument in[2], out[2];
    in[0] = argument("Name", "The name to greet", stringType, UA_VALUERANK_SCALAR);
    out[0] = argument("Greeting", "The greeting", stringType, UA_VALUERANK_SCALAR);
    res |= addMethod("Methods.Hello", "Hello", "Returns a greeting",
                     helloCallback, 1, in, 1, out);

    in[0] = argument("A", "First summand", doubleType, UA_VALUERANK_SCALAR);
    in[1] = argument("B", "Second summand", doubleType, UA_VALUERANK_SCALAR);
    out[0] = argument("Sum", "A + B", doubleType, UA_VALUERANK_SCALAR);
    res |= addMethod("Methods.Add", "Add", "Adds two Doubles",
                     addCallback, 2, in, 1, out);

    in[0] = argument("A", "First factor", int32Type, UA_VALUERANK_SCALAR);
    in[1] = argument("B", "Second factor", int32Type, UA_VALUERANK_SCALAR);
    out[0] = argument("Product", "A * B", int32Type, UA_VALUERANK_SCALAR);
    res |= addMethod("Methods.Multiply", "Multiply",
                     "Multiplies two Int32. Returns BadOutOfRange on overflow.",
                     multiplyCallback, 2, in, 1, out);

    in[0] = argument("Value", "Any value", UA_NS0ID(BASEDATATYPE), UA_VALUERANK_ANY);
    out[0] = argument("Value", "The input value", UA_NS0ID(BASEDATATYPE),
                      UA_VALUERANK_ANY);
    res |= addMethod("Methods.Echo", "Echo", "Returns the input value",
                     echoCallback, 1, in, 1, out);

    res |= addMethod("Methods.NoArguments", "NoArguments",
                     "Method without arguments", noArgumentsCallback, 0, NULL, 0, NULL);

    in[0] = argument("Text", "Text to log", stringType, UA_VALUERANK_SCALAR);
    res |= addMethod("Methods.InputOnly", "InputOnly",
                     "Method without output arguments", inputOnlyCallback,
                     1, in, 0, NULL);

    out[0] = argument("Now", "The current time", UA_TYPES[UA_TYPES_DATETIME].typeId,
                      UA_VALUERANK_SCALAR);
    out[1] = argument("CallCount", "Number of Method calls",
                      UA_TYPES[UA_TYPES_UINT32].typeId, UA_VALUERANK_SCALAR);
    res |= addMethod("Methods.OutputOnly", "OutputOnly",
                     "Method without input arguments", outputOnlyCallback,
                     0, NULL, 2, out);

    in[0] = argument("Values", "The values", doubleType, UA_VALUERANK_ONE_DIMENSION);
    out[0] = argument("Sum", "Sum of the values", doubleType, UA_VALUERANK_SCALAR);
    res |= addMethod("Methods.ArraySum", "ArraySum", "Sums up an array",
                     arraySumCallback, 1, in, 1, out);

    in[0] = argument("Values", "The values", int32Type, UA_VALUERANK_ONE_DIMENSION);
    out[0] = argument("Reversed", "The values in reverse order", int32Type,
                      UA_VALUERANK_ONE_DIMENSION);
    res |= addMethod("Methods.ReverseArray", "ReverseArray", "Reverses an array",
                     reverseArrayCallback, 1, in, 1, out);

    const UA_NodeId pointType = UA_NODEID_NUMERIC(sample.ns, 3001);
    in[0] = argument("Point", "A SamplePoint", pointType, UA_VALUERANK_SCALAR);
    in[1] = argument("Factor", "Scale factor", doubleType, UA_VALUERANK_SCALAR);
    out[0] = argument("Scaled", "The scaled SamplePoint", pointType,
                      UA_VALUERANK_SCALAR);
    res |= addMethod("Methods.ScalePoint", "ScalePoint",
                     "Scales a SamplePoint (custom structure argument)",
                     scalePointCallback, 2, in, 1, out);

    in[0] = argument("StatusCode", "The StatusCode to return",
                     UA_TYPES[UA_TYPES_STATUSCODE].typeId, UA_VALUERANK_SCALAR);
    res |= addMethod("Methods.Fail", "Fail",
                     "Returns the given StatusCode as the Method result",
                     failCallback, 1, in, 0, NULL);

    in[0] = argument("Duration", "Duration in ms (max. 60000)",
                     UA_TYPES[UA_TYPES_UINT32].typeId, UA_VALUERANK_SCALAR);
    out[0] = argument("Result", "Completion message", stringType, UA_VALUERANK_SCALAR);
    res |= addMethod("Methods.LongRunning", "LongRunning",
                     "Completes asynchronously after the given duration",
                     longRunningCallback, 1, in, 1, out);
    return res;
}
