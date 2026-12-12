/* This work is licensed under a Creative Commons CCZero 1.0 Universal License.
 * See http://creativecommons.org/publicdomain/zero/1.0/ for more information. */

/* The data nodes of the sample server below Objects/SampleServer, in the
 * namespace http://open62541.org/SampleServer/ (index 2):
 *
 * - Static: Scalar, Array and Matrix Variables of every built-in DataType,
 *   structures, enumerations, custom DataTypes and AccessLevel variants
 * - Dynamic: The same types with values that change periodically, simulation
 *   signals and Variables that are computed when they are read
 * - DataAccess: The Variable types of OPC UA Part 8
 * - References: A deep hierarchy, a Folder with many Variables and a View
 *
 * Most nodes have string NodeIds that follow the browse path, for example
 * ``ns=2;s=Static.Scalar.Int32``. Folders are FolderType Objects and reference
 * their children with Organizes. */

#include <open62541/server.h>

#include <math.h>
#include <stdio.h>
#include <string.h>

#include "sample_server.h"

#ifndef M_PI
# define M_PI 3.14159265358979323846
#endif

/**
 * Sample Values
 * ^^^^^^^^^^^^^
 * ``sample_fillValue`` creates a value of any DataType from a seed. Structures
 * are filled member by member with the layout rules of ``UA_copy``. Every other
 * optional field is left out, unions select a member from the seed. */

#define FILL_MAX_DEPTH 3

static const UA_StatusCode sampleStatusCodes[] = {
    UA_STATUSCODE_GOOD,
    UA_STATUSCODE_GOODCLAMPED,
    UA_STATUSCODE_UNCERTAINLASTUSABLEVALUE,
    UA_STATUSCODE_UNCERTAINSENSORNOTACCURATE,
    UA_STATUSCODE_BADOUTOFRANGE,
    UA_STATUSCODE_BADDEVICEFAILURE
};

static void
fillValueDepth(const UA_DataType *type, UA_UInt32 seed, void *dst, size_t depth);

/* A macro to keep the format string a literal */
#define FORMAT_STRING(dst, fmt, seed) do {                  \
        char formatBuf[64];                                 \
        snprintf(formatBuf, sizeof(formatBuf), fmt,         \
                 (unsigned)(seed));                         \
        *(dst) = UA_STRING_ALLOC(formatBuf);                \
    } while(0)

static void
fillNodeId(UA_NodeId *id, UA_UInt16 ns, UA_UInt32 seed) {
    /* Alternate between the four NodeId types */
    char buf[64];
    switch(seed % 4) {
    case 0:
        *id = UA_NODEID_NUMERIC(ns, seed);
        break;
    case 1:
        snprintf(buf, sizeof(buf), "Node%u", (unsigned)seed);
        *id = UA_NODEID_STRING_ALLOC(ns, buf);
        break;
    case 2: {
        UA_Guid guid;
        fillValueDepth(&UA_TYPES[UA_TYPES_GUID], seed, &guid, 0);
        *id = UA_NODEID_GUID(ns, guid);
        break; }
    default:
        snprintf(buf, sizeof(buf), "Opaque%u", (unsigned)seed);
        *id = UA_NODEID_BYTESTRING_ALLOC(ns, buf);
        break;
    }
}

static void
fillArrayMember(const UA_DataType *type, UA_UInt32 seed, size_t *length,
                void **array, size_t depth) {
    if(depth >= FILL_MAX_DEPTH)
        return;
    const size_t n = 2;
    void *a = UA_Array_new(n, type);
    if(!a)
        return;
    for(size_t i = 0; i < n; i++)
        fillValueDepth(type, seed + (UA_UInt32)i,
                       (void*)((uintptr_t)a + i * type->memSize), depth + 1);
    *array = a;
    *length = n;
}

/* Iterate the members like copyStructure in ua_types.c. The same layout is
 * used for structures with and without optional fields. */
static void
fillStructure(const UA_DataType *type, UA_UInt32 seed, void *dst, size_t depth) {
    uintptr_t ptr = (uintptr_t)dst;
    for(size_t i = 0; i < type->membersSize; i++) {
        const UA_DataTypeMember *m = &type->members[i];
        const UA_DataType *mt = m->memberType;
        const UA_UInt32 memberSeed = seed + (UA_UInt32)i;
        ptr += m->padding;
        if(!m->isOptional) {
            if(!m->isArray) {
                fillValueDepth(mt, memberSeed, (void*)ptr, depth + 1);
                ptr += mt->memSize;
            } else {
                fillArrayMember(mt, memberSeed, (size_t*)ptr,
                                (void**)(ptr + sizeof(size_t)), depth);
                ptr += sizeof(size_t) + sizeof(void*);
            }
            continue;
        }

        /* Optional field */
        const UA_Boolean present =
            ((seed + i) % 2) == 0 && depth < FILL_MAX_DEPTH;
        if(!m->isArray) {
            if(present) {
                void *p = UA_new(mt);
                if(p) {
                    fillValueDepth(mt, memberSeed, p, depth + 1);
                    *(void**)ptr = p;
                }
            }
            ptr += sizeof(void*);
        } else {
            if(present)
                fillArrayMember(mt, memberSeed, (size_t*)ptr,
                                (void**)(ptr + sizeof(size_t)), depth);
            ptr += sizeof(size_t) + sizeof(void*);
        }
    }
}

/* The padding of a union member is its offset from the start of the union */
static void
fillUnion(const UA_DataType *type, UA_UInt32 seed, void *dst, size_t depth) {
    if(type->membersSize == 0)
        return;
    const UA_UInt32 selection = 1 + seed % type->membersSize;
    *(UA_UInt32*)dst = selection;
    const UA_DataTypeMember *m = &type->members[selection - 1];
    uintptr_t ptr = (uintptr_t)dst + m->padding;
    if(m->isArray)
        fillArrayMember(m->memberType, seed, (size_t*)ptr,
                        (void**)(ptr + sizeof(size_t)), depth);
    else
        fillValueDepth(m->memberType, seed, (void*)ptr, depth + 1);
}

static void
fillValueDepth(const UA_DataType *type, UA_UInt32 seed, void *dst, size_t depth) {
    switch(type->typeKind) {
    case UA_DATATYPEKIND_BOOLEAN:
        *(UA_Boolean*)dst = (seed % 2) == 1;
        break;
    case UA_DATATYPEKIND_SBYTE:
        *(UA_SByte*)dst = (UA_SByte)((UA_Int32)(seed % 256) - 128);
        break;
    case UA_DATATYPEKIND_BYTE:
        *(UA_Byte*)dst = (UA_Byte)seed;
        break;
    case UA_DATATYPEKIND_INT16:
        *(UA_Int16*)dst = (UA_Int16)((UA_Int32)(seed % 65536) - 32768);
        break;
    case UA_DATATYPEKIND_UINT16:
        *(UA_UInt16*)dst = (UA_UInt16)seed;
        break;
    case UA_DATATYPEKIND_INT32:
        *(UA_Int32*)dst = (UA_Int32)(seed % 2000000) - 1000000;
        break;
    case UA_DATATYPEKIND_UINT32:
        *(UA_UInt32*)dst = seed;
        break;
    case UA_DATATYPEKIND_INT64:
        *(UA_Int64*)dst = ((UA_Int64)seed - 1000000) * 1000;
        break;
    case UA_DATATYPEKIND_UINT64:
        *(UA_UInt64*)dst = (UA_UInt64)seed * 1000;
        break;
    case UA_DATATYPEKIND_FLOAT:
        *(UA_Float*)dst = (UA_Float)(seed % 100000) * 0.5f;
        break;
    case UA_DATATYPEKIND_DOUBLE:
        *(UA_Double*)dst = (UA_Double)(seed % 1000000) * 0.25;
        break;
    case UA_DATATYPEKIND_STRING:
        FORMAT_STRING((UA_String*)dst, "String %u", seed);
        break;
    case UA_DATATYPEKIND_DATETIME:
        *(UA_DateTime*)dst = UA_DateTime_now() - (UA_DateTime)(seed % 1000) * UA_DATETIME_SEC;
        break;
    case UA_DATATYPEKIND_GUID: {
        UA_Guid *g = (UA_Guid*)dst;
        g->data1 = seed;
        g->data2 = 0x6254;
        g->data3 = 0x0541;
        for(size_t i = 0; i < 8; i++)
            g->data4[i] = (UA_Byte)((seed >> ((i % 4) * 8)) ^ (UA_UInt32)i);
        break; }
    case UA_DATATYPEKIND_BYTESTRING: {
        UA_ByteString *bs = (UA_ByteString*)dst;
        if(UA_ByteString_allocBuffer(bs, 16) != UA_STATUSCODE_GOOD)
            break;
        for(size_t i = 0; i < bs->length; i++)
            bs->data[i] = (UA_Byte)(seed + i);
        break; }
    case UA_DATATYPEKIND_XMLELEMENT:
        FORMAT_STRING((UA_String*)dst, "<Value>%u</Value>", seed);
        break;
    case UA_DATATYPEKIND_NODEID:
        fillNodeId((UA_NodeId*)dst, sample.ns, seed);
        break;
    case UA_DATATYPEKIND_EXPANDEDNODEID: {
        UA_ExpandedNodeId *en = (UA_ExpandedNodeId*)dst;
        if(seed % 2 == 0) {
            /* With the NamespaceUri instead of the index */
            fillNodeId(&en->nodeId, 0, seed);
            en->namespaceUri = UA_STRING_ALLOC(SAMPLE_NAMESPACE_URI);
        } else {
            fillNodeId(&en->nodeId, sample.ns, seed);
        }
        break; }
    case UA_DATATYPEKIND_STATUSCODE:
        *(UA_StatusCode*)dst = sampleStatusCodes[seed % (sizeof(sampleStatusCodes) /
                                                         sizeof(UA_StatusCode))];
        break;
    case UA_DATATYPEKIND_QUALIFIEDNAME: {
        UA_QualifiedName *qn = (UA_QualifiedName*)dst;
        qn->namespaceIndex = sample.ns;
        FORMAT_STRING(&qn->name, "Name%u", seed);
        break; }
    case UA_DATATYPEKIND_LOCALIZEDTEXT: {
        UA_LocalizedText *lt = (UA_LocalizedText*)dst;
        if(seed % 2 == 0) {
            lt->locale = UA_STRING_ALLOC("en-US");
            FORMAT_STRING(&lt->text, "Text %u", seed);
        } else {
            lt->locale = UA_STRING_ALLOC("de-DE");
            FORMAT_STRING(&lt->text, "Text %u (de)", seed);
        }
        break; }
    case UA_DATATYPEKIND_EXTENSIONOBJECT: {
        UA_Range range;
        range.low = (UA_Double)(seed % 1000);
        range.high = range.low + 100.0;
        UA_ExtensionObject_setValueCopy((UA_ExtensionObject*)dst, &range,
                                        &UA_TYPES[UA_TYPES_RANGE]);
        break; }
    case UA_DATATYPEKIND_DATAVALUE: {
        UA_DataValue *dv = (UA_DataValue*)dst;
        UA_Int32 v = (UA_Int32)(seed % 100000);
        UA_Variant_setScalarCopy(&dv->value, &v, &UA_TYPES[UA_TYPES_INT32]);
        dv->hasValue = true;
        dv->sourceTimestamp = UA_DateTime_now();
        dv->hasSourceTimestamp = true;
        break; }
    case UA_DATATYPEKIND_VARIANT: {
        UA_Double d = (UA_Double)(seed % 1000000) * 0.25;
        UA_Variant_setScalarCopy((UA_Variant*)dst, &d, &UA_TYPES[UA_TYPES_DOUBLE]);
        break; }
    case UA_DATATYPEKIND_DIAGNOSTICINFO: {
        /* No SymbolicId etc. They index into the StringTable of a response. */
        UA_DiagnosticInfo *di = (UA_DiagnosticInfo*)dst;
        di->hasAdditionalInfo = true;
        FORMAT_STRING(&di->additionalInfo, "Diagnostic info %u", seed);
        di->hasInnerStatusCode = true;
        di->innerStatusCode = UA_STATUSCODE_BADUNEXPECTEDERROR;
        break; }
    case UA_DATATYPEKIND_ENUM: {
        UA_Int32 v = 0;
        if(type->membersSize > 0)
            v = (UA_Int32)(intptr_t)type->members[seed % type->membersSize].memberType;
        *(UA_Int32*)dst = v;
        break; }
    case UA_DATATYPEKIND_STRUCTURE:
    case UA_DATATYPEKIND_OPTSTRUCT:
        fillStructure(type, seed, dst, depth);
        break;
    case UA_DATATYPEKIND_UNION:
        fillUnion(type, seed, dst, depth);
        break;
    default:
        break; /* Leave the initialized value */
    }
}

void
sample_fillValue(const UA_DataType *type, UA_UInt32 seed, void *dst) {
    fillValueDepth(type, seed, dst, 0);
}

/* A scalar Variant cannot contain a Variant. The content is used instead. */
static UA_StatusCode
makeScalar(const UA_DataType *type, UA_UInt32 seed, UA_Variant *out) {
    UA_Variant_init(out);
    void *data = UA_new(type);
    if(!data)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    sample_fillValue(type, seed, data);
    if(type == &UA_TYPES[UA_TYPES_VARIANT]) {
        *out = *(UA_Variant*)data;
        UA_free(data);
        return UA_STATUSCODE_GOOD;
    }
    UA_Variant_setScalar(out, data, type);
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
makeArray(const UA_DataType *type, UA_UInt32 seed, size_t length, UA_Variant *out) {
    UA_Variant_init(out);
    void *data = UA_Array_new(length, type);
    if(!data)
        return UA_STATUSCODE_BADOUTOFMEMORY;
    for(size_t i = 0; i < length; i++)
        sample_fillValue(type, seed + (UA_UInt32)i,
                         (void*)((uintptr_t)data + i * type->memSize));
    UA_Variant_setArray(out, data, length, type);
    return UA_STATUSCODE_GOOD;
}

static UA_StatusCode
makeMatrix(const UA_DataType *type, UA_UInt32 seed, UA_UInt32 rows,
           UA_UInt32 cols, UA_Variant *out) {
    UA_StatusCode res = makeArray(type, seed, (size_t)rows * cols, out);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    out->arrayDimensions = (UA_UInt32*)UA_Array_new(2, &UA_TYPES[UA_TYPES_UINT32]);
    if(!out->arrayDimensions) {
        UA_Variant_clear(out);
        return UA_STATUSCODE_BADOUTOFMEMORY;
    }
    out->arrayDimensions[0] = rows;
    out->arrayDimensions[1] = cols;
    out->arrayDimensionsSize = 2;
    return UA_STATUSCODE_GOOD;
}

/**
 * Node Helpers
 * ^^^^^^^^^^^^ */

UA_StatusCode
sample_addFolder(const char *id, const char *name, const UA_NodeId parent) {
    UA_ObjectAttributes attr = UA_ObjectAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)name);
    return UA_Server_addObjectNode(sample.server, sampleId(id), parent,
                                   UA_NS0ID(ORGANIZES),
                                   UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name),
                                   UA_NS0ID(FOLDERTYPE), attr, NULL, NULL);
}

static UA_StatusCode
addTypedVariable(const char *id, const char *name, const UA_NodeId parent,
                 const UA_NodeId typeDefinition, const UA_NodeId dataType,
                 UA_Int32 valueRank, const UA_Variant *value, UA_Byte accessLevel) {
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)name);
    attr.dataType = dataType;
    attr.valueRank = valueRank;
    attr.accessLevel = accessLevel;
    attr.userAccessLevel = accessLevel;
    UA_UInt32 dims[2] = {0, 0};
    if(valueRank > 0) {
        attr.arrayDimensions = dims;
        attr.arrayDimensionsSize = (size_t)valueRank;
    }
    if(value)
        attr.value = *value;
    return UA_Server_addVariableNode(sample.server, sampleId(id), parent,
                                     UA_NS0ID(ORGANIZES),
                                     UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name),
                                     typeDefinition, attr, NULL, NULL);
}

static UA_StatusCode
addVariable(const char *id, const char *name, const UA_NodeId parent,
            const UA_NodeId dataType, UA_Int32 valueRank,
            const UA_Variant *value, UA_Byte accessLevel) {
    return addTypedVariable(id, name, parent, UA_NS0ID(BASEDATAVARIABLETYPE), dataType,
                            valueRank, value, accessLevel);
}

/* A scalar Variable whose DataType is the type of the value */
static UA_StatusCode
addScalar(const char *id, const char *name, const char *parent,
          const UA_NodeId typeDefinition, const void *value, const UA_DataType *type,
          UA_Byte accessLevel) {
    UA_Variant v;
    UA_Variant_setScalar(&v, (void*)(uintptr_t)value, type);
    return addTypedVariable(id, name, sampleId(parent), typeDefinition, type->typeId,
                            UA_VALUERANK_SCALAR, &v, accessLevel);
}

/* Write a value with the current SourceTimestamp */
static void
writeNow(const UA_NodeId id, const UA_Variant *value) {
    UA_WriteValue wv;
    UA_WriteValue_init(&wv);
    wv.nodeId = id;
    wv.attributeId = UA_ATTRIBUTEID_VALUE;
    wv.value.value = *value;
    wv.value.hasValue = true;
    wv.value.sourceTimestamp = UA_DateTime_now();
    wv.value.hasSourceTimestamp = true;
    UA_Server_write(sample.server, &wv);
}

static void
writeScalarNow(const char *id, const void *value, const UA_DataType *type) {
    UA_Variant v;
    UA_Variant_setScalar(&v, (void*)(uintptr_t)value, type);
    writeNow(sampleId(id), &v);
}

/* Write a Property. Add it if the type does not instantiate it. */
static UA_StatusCode
setProperty(const UA_NodeId node, const char *name, const void *value,
            size_t arraySize, const UA_DataType *type) {
    UA_Variant v;
    if(arraySize > 0)
        UA_Variant_setArray(&v, (void*)(uintptr_t)value, arraySize, type);
    else
        UA_Variant_setScalar(&v, (void*)(uintptr_t)value, type);
    UA_QualifiedName qn = UA_QUALIFIEDNAME(0, (char*)(uintptr_t)name);
    if(UA_Server_writeObjectProperty(sample.server, node, qn, v) == UA_STATUSCODE_GOOD)
        return UA_STATUSCODE_GOOD;

    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("", (char*)(uintptr_t)name);
    attr.dataType = type->typeId;
    attr.valueRank = UA_VALUERANK_SCALAR;
    UA_UInt32 dims[1] = {0};
    if(arraySize > 0) {
        attr.valueRank = UA_VALUERANK_ONE_DIMENSION;
        attr.arrayDimensions = dims;
        attr.arrayDimensionsSize = 1;
    }
    attr.value = v;
    return UA_Server_addVariableNode(sample.server, UA_NODEID_NUMERIC(sample.ns, 0),
                                     node, UA_NS0ID(HASPROPERTY), qn,
                                     UA_NS0ID(PROPERTYTYPE), attr, NULL, NULL);
}

/**
 * Built-in DataTypes
 * ^^^^^^^^^^^^^^^^^^
 * ``Static/Scalar``, ``Static/Array`` (10 elements) and ``Static/Matrix``
 * (3x3) contain one Variable per DataType of the table below, for example
 * ``ns=2;s=Static.Matrix.Double``. They are writable and keep the written
 * value. ``Dynamic/Scalar`` and ``Dynamic/Array`` have the same Variables
 * read-only, with random values. The values come from sample_fillValue:
 * numbers derived from the index, "String <n>", the current time minus n
 * seconds, NodeIds of all four identifier types, ExpandedNodeIds with and
 * without NamespaceUri, LocalizedTexts in en-US and de-DE, a Range in the
 * ExtensionObject, an Int32 with SourceTimestamp in the DataValue.
 *
 * Besides the built-in DataTypes there are the commonly used derived and
 * abstract DataTypes. The value of the "Variant" Variable (DataType
 * BaseDataType) is a Double. Its arrays contain Variants. */

typedef struct {
    const char *name;
    UA_UInt16 typeIndex;  /* UA_TYPES index of the value */
    UA_UInt32 dataType;   /* NS0 DataType if different from the value type */
} SampleType;

static const SampleType sampleTypes[] = {
    {"Boolean", UA_TYPES_BOOLEAN, 0},
    {"SByte", UA_TYPES_SBYTE, 0},
    {"Byte", UA_TYPES_BYTE, 0},
    {"Int16", UA_TYPES_INT16, 0},
    {"UInt16", UA_TYPES_UINT16, 0},
    {"Int32", UA_TYPES_INT32, 0},
    {"UInt32", UA_TYPES_UINT32, 0},
    {"Int64", UA_TYPES_INT64, 0},
    {"UInt64", UA_TYPES_UINT64, 0},
    {"Float", UA_TYPES_FLOAT, 0},
    {"Double", UA_TYPES_DOUBLE, 0},
    {"String", UA_TYPES_STRING, 0},
    {"DateTime", UA_TYPES_DATETIME, 0},
    {"Guid", UA_TYPES_GUID, 0},
    {"ByteString", UA_TYPES_BYTESTRING, 0},
    {"XmlElement", UA_TYPES_XMLELEMENT, 0},
    {"NodeId", UA_TYPES_NODEID, 0},
    {"ExpandedNodeId", UA_TYPES_EXPANDEDNODEID, 0},
    {"StatusCode", UA_TYPES_STATUSCODE, 0},
    {"QualifiedName", UA_TYPES_QUALIFIEDNAME, 0},
    {"LocalizedText", UA_TYPES_LOCALIZEDTEXT, 0},
    {"ExtensionObject", UA_TYPES_EXTENSIONOBJECT, 0},
    {"DataValue", UA_TYPES_DATAVALUE, 0},
    {"Variant", UA_TYPES_VARIANT, UA_NS0ID_BASEDATATYPE},
    {"DiagnosticInfo", UA_TYPES_DIAGNOSTICINFO, 0},
    {"Duration", UA_TYPES_DOUBLE, UA_NS0ID_DURATION},
    {"UtcTime", UA_TYPES_DATETIME, UA_NS0ID_UTCTIME},
    {"LocaleId", UA_TYPES_STRING, UA_NS0ID_LOCALEID},
    {"Number", UA_TYPES_DOUBLE, UA_NS0ID_NUMBER},
    {"Integer", UA_TYPES_INT64, UA_NS0ID_INTEGER},
    {"UInteger", UA_TYPES_UINT64, UA_NS0ID_UINTEGER}
};

#define SAMPLE_TYPES_SIZE (sizeof(sampleTypes) / sizeof(sampleTypes[0]))

static UA_NodeId
sampleTypeDataType(const SampleType *t) {
    if(t->dataType != 0)
        return UA_NODEID_NUMERIC(0, t->dataType);
    return UA_TYPES[t->typeIndex].typeId;
}

typedef enum {
    SAMPLE_SCALAR,
    SAMPLE_ARRAY,
    SAMPLE_MATRIX
} SampleShape;

static UA_StatusCode
makeValue(const UA_DataType *type, SampleShape shape, UA_UInt32 seed, UA_Variant *out) {
    switch(shape) {
    case SAMPLE_SCALAR: return makeScalar(type, seed, out);
    case SAMPLE_ARRAY: return makeArray(type, seed, SAMPLE_ARRAY_LENGTH, out);
    default: return makeMatrix(type, seed, 3, 3, out);
    }
}

static const UA_Int32 shapeValueRank[3] = {
    UA_VALUERANK_SCALAR, UA_VALUERANK_ONE_DIMENSION, UA_VALUERANK_TWO_DIMENSIONS
};

/* Add a Variable for every sample type below the folder */
static UA_StatusCode
addTypeVariables(const char *folderId, SampleShape shape, UA_Byte accessLevel) {
    UA_StatusCode res = UA_STATUSCODE_GOOD;
    for(size_t i = 0; i < SAMPLE_TYPES_SIZE; i++) {
        const SampleType *t = &sampleTypes[i];
        UA_Variant v;
        res |= makeValue(&UA_TYPES[t->typeIndex], shape, (UA_UInt32)i + 1, &v);
        char id[128];
        snprintf(id, sizeof(id), "%s.%s", folderId, t->name);
        res |= addVariable(id, t->name, sampleId(folderId), sampleTypeDataType(t),
                           shapeValueRank[shape], &v, accessLevel);
        UA_Variant_clear(&v);
    }
    return res;
}

/**
 * Custom DataTypes
 * ^^^^^^^^^^^^^^^^
 * DataTypes of the sample namespace with a DataTypeDefinition and a Default
 * Binary encoding. Clients have to decode them from the DataTypeDefinition
 * Attribute:
 *
 * ==================  ======  ========  =========================================
 * DataType            NodeId  Encoding  Definition
 * ==================  ======  ========  =========================================
 * SamplePoint         i=3001  i=3101    Structure: X, Y, Z (Double)
 * SampleMeasurement   i=3002  i=3102    Structure: Name, Value, Timestamp,
 *                                       Samples (Double[]), Location (SamplePoint)
 * SampleOptional      i=3003  i=3103    Optional fields: Mandatory (Int32),
 *                                       OptionalDouble, OptionalString
 * SampleUnion         i=3004  i=3104    Union: IntValue (Int32), StringValue,
 *                                       Point (SamplePoint)
 * SampleColor         i=3005            Enumeration: Red=0, Green=1, Blue=2,
 *                                       Black=10 (with EnumValues Property)
 * ==================  ======  ========  =========================================
 *
 * The values alternate which optional fields are present and which union
 * member is selected. */

#define SAMPLE_TYPE_POINT        3001
#define SAMPLE_TYPE_MEASUREMENT  3002
#define SAMPLE_TYPE_OPTIONAL     3003
#define SAMPLE_TYPE_UNION        3004
#define SAMPLE_TYPE_COLOR        3005
#define SAMPLE_ENCODING_OFFSET   100

static UA_StructureField
field(const char *name, const UA_NodeId dataType, UA_Int32 valueRank,
      UA_Boolean isOptional) {
    UA_StructureField f;
    UA_StructureField_init(&f);
    f.name = UA_STRING((char*)(uintptr_t)name);
    f.dataType = dataType;
    f.valueRank = valueRank;
    f.isOptional = isOptional;
    return f;
}

static UA_StatusCode
addStructureType(UA_UInt32 id, const char *name, UA_StructureType structureType,
                 UA_StructureField *fields, size_t fieldsSize) {
    UA_Server *server = sample.server;
    const UA_NodeId typeId = UA_NODEID_NUMERIC(sample.ns, id);
    const UA_NodeId encodingId =
        UA_NODEID_NUMERIC(sample.ns, id + SAMPLE_ENCODING_OFFSET);
    const UA_NodeId parent = (structureType == UA_STRUCTURETYPE_UNION) ?
        UA_NS0ID(UNION) : UA_NS0ID(STRUCTURE);

    /* Register the layout */
    UA_StructureDescription sd;
    UA_StructureDescription_init(&sd);
    sd.dataTypeId = typeId;
    sd.name = UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name);
    sd.structureDefinition.defaultEncodingId = encodingId;
    sd.structureDefinition.baseDataType = parent;
    sd.structureDefinition.structureType = structureType;
    sd.structureDefinition.fields = fields;
    sd.structureDefinition.fieldsSize = fieldsSize;
    UA_ExtensionObject eo;
    UA_ExtensionObject_setValue(&eo, &sd, &UA_TYPES[UA_TYPES_STRUCTUREDESCRIPTION]);
    UA_StatusCode res = UA_Server_addDataTypeFromDescription(server, &eo);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* The DataType node */
    UA_DataTypeAttributes attr = UA_DataTypeAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)name);
    res = UA_Server_addDataTypeNode(server, typeId, parent, UA_NS0ID(HASSUBTYPE),
                                    sd.name, attr, NULL, NULL);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* The Default Binary encoding. It has no hierarchical parent. */
    UA_ObjectAttributes oattr = UA_ObjectAttributes_default;
    oattr.displayName = UA_LOCALIZEDTEXT("", "Default Binary");
    res = UA_Server_addObjectNode(server, encodingId, UA_NODEID_NULL, UA_NODEID_NULL,
                                  UA_QUALIFIEDNAME(0, "Default Binary"),
                                  UA_NS0ID(DATATYPEENCODINGTYPE), oattr, NULL, NULL);
    if(res != UA_STATUSCODE_GOOD)
        return res;
    return UA_Server_addReference(server, typeId, UA_NS0ID(HASENCODING),
                                  UA_EXPANDEDNODEID_NUMERIC(sample.ns,
                                                            id + SAMPLE_ENCODING_OFFSET),
                                  true);
}

static UA_StatusCode
addColorType(void) {
    const char *names[4] = {"Red", "Green", "Blue", "Black"};
    const UA_Int64 values[4] = {0, 1, 2, 10};
    UA_EnumField fields[4];
    UA_EnumValueType enumValues[4];
    for(size_t i = 0; i < 4; i++) {
        UA_EnumField_init(&fields[i]);
        fields[i].value = values[i];
        fields[i].name = UA_STRING((char*)(uintptr_t)names[i]);
        fields[i].displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)names[i]);
        UA_EnumValueType_init(&enumValues[i]);
        enumValues[i].value = values[i];
        enumValues[i].displayName = fields[i].displayName;
    }

    const UA_NodeId typeId = UA_NODEID_NUMERIC(sample.ns, SAMPLE_TYPE_COLOR);
    UA_EnumDescription ed;
    UA_EnumDescription_init(&ed);
    ed.dataTypeId = typeId;
    ed.name = UA_QUALIFIEDNAME(sample.ns, "SampleColor");
    ed.builtInType = UA_TYPES_INT32 + 1; /* The built-in type id of Int32 */
    ed.enumDefinition.fields = fields;
    ed.enumDefinition.fieldsSize = 4;
    UA_ExtensionObject eo;
    UA_ExtensionObject_setValue(&eo, &ed, &UA_TYPES[UA_TYPES_ENUMDESCRIPTION]);
    UA_StatusCode res = UA_Server_addDataTypeFromDescription(sample.server, &eo);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    UA_DataTypeAttributes attr = UA_DataTypeAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", "SampleColor");
    res = UA_Server_addDataTypeNode(sample.server, typeId, UA_NS0ID(ENUMERATION),
                                    UA_NS0ID(HASSUBTYPE), ed.name, attr, NULL, NULL);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    /* The EnumValues Property for clients that do not read the
     * DataTypeDefinition */
    return setProperty(typeId, "EnumValues", enumValues, 4,
                       &UA_TYPES[UA_TYPES_ENUMVALUETYPE]);
}

UA_StatusCode
sample_addCustomDataTypes(void) {
    const UA_NodeId doubleType = UA_TYPES[UA_TYPES_DOUBLE].typeId;
    const UA_NodeId pointType = UA_NODEID_NUMERIC(sample.ns, SAMPLE_TYPE_POINT);

    UA_StructureField pointFields[3] = {
        field("X", doubleType, UA_VALUERANK_SCALAR, false),
        field("Y", doubleType, UA_VALUERANK_SCALAR, false),
        field("Z", doubleType, UA_VALUERANK_SCALAR, false)
    };
    UA_StatusCode res = addStructureType(SAMPLE_TYPE_POINT, "SamplePoint",
                                         UA_STRUCTURETYPE_STRUCTURE, pointFields, 3);

    UA_StructureField measurementFields[5] = {
        field("Name", UA_TYPES[UA_TYPES_STRING].typeId, UA_VALUERANK_SCALAR, false),
        field("Value", doubleType, UA_VALUERANK_SCALAR, false),
        field("Timestamp", UA_TYPES[UA_TYPES_DATETIME].typeId, UA_VALUERANK_SCALAR, false),
        field("Samples", doubleType, UA_VALUERANK_ONE_DIMENSION, false),
        field("Location", pointType, UA_VALUERANK_SCALAR, false)
    };
    res |= addStructureType(SAMPLE_TYPE_MEASUREMENT, "SampleMeasurement",
                            UA_STRUCTURETYPE_STRUCTURE, measurementFields, 5);

    UA_StructureField optionalFields[3] = {
        field("Mandatory", UA_TYPES[UA_TYPES_INT32].typeId, UA_VALUERANK_SCALAR, false),
        field("OptionalDouble", doubleType, UA_VALUERANK_SCALAR, true),
        field("OptionalString", UA_TYPES[UA_TYPES_STRING].typeId, UA_VALUERANK_SCALAR, true)
    };
    res |= addStructureType(SAMPLE_TYPE_OPTIONAL, "SampleOptional",
                            UA_STRUCTURETYPE_STRUCTUREWITHOPTIONALFIELDS,
                            optionalFields, 3);

    UA_StructureField unionFields[3] = {
        field("IntValue", UA_TYPES[UA_TYPES_INT32].typeId, UA_VALUERANK_SCALAR, false),
        field("StringValue", UA_TYPES[UA_TYPES_STRING].typeId, UA_VALUERANK_SCALAR, false),
        field("Point", pointType, UA_VALUERANK_SCALAR, false)
    };
    res |= addStructureType(SAMPLE_TYPE_UNION, "SampleUnion",
                            UA_STRUCTURETYPE_UNION, unionFields, 3);

    res |= addColorType();
    return res;
}

/**
 * Static Nodes
 * ^^^^^^^^^^^^
 * All Variables below ``Static`` are writable and keep the written value.
 * ``Static/Structures``, ``Static/Enumerations`` and ``Static/CustomTypes``
 * have a scalar (``<Name>``) and an array (``<Name>Array``, three elements)
 * Variable per DataType.
 *
 * The writable Variables have the AccessLevel SAMPLE_ACCESSLEVEL_RW, so they
 * accept Writes that carry a StatusCode or timestamps. ``Static/AccessLevels``
 * has the exceptions for negative tests:
 *
 * ====================  ==========================================================
 * ReadOnly              CurrentRead
 * WriteOnly             no CurrentRead. Read returns Bad_UserAccessDenied
 *                       (open62541 does not return Bad_NotReadable)
 * ReadWrite             CurrentRead and CurrentWrite only. A Write with a
 *                       StatusCode or timestamp returns Bad_WriteNotSupported
 * NoAccess              no access
 * AnyValue              BaseDataType, ValueRank Any: accepts any value
 * ScalarOrOneDimension  Int32 with ValueRank ScalarOrOneDimension
 * BadStatus             value with Bad_DeviceFailure
 * UncertainStatus       value with Uncertain_LastUsableValue
 * ====================  ========================================================== */

/* Structures and enumerations of namespace zero */
static const UA_UInt16 ns0StructureTypes[] = {
    UA_TYPES_RANGE,
    UA_TYPES_EUINFORMATION,
    UA_TYPES_TIMEZONEDATATYPE,
    UA_TYPES_ARGUMENT,
    UA_TYPES_ENUMVALUETYPE,
    UA_TYPES_BUILDINFO,
    UA_TYPES_SERVERSTATUSDATATYPE,
    UA_TYPES_KEYVALUEPAIR,
#ifdef UA_TYPES_THREEDVECTOR
    UA_TYPES_THREEDVECTOR,
#endif
#ifdef UA_TYPES_THREEDCARTESIANCOORDINATES
    UA_TYPES_THREEDCARTESIANCOORDINATES,
#endif
#ifdef UA_TYPES_XVTYPE
    UA_TYPES_XVTYPE,
#endif
#ifdef UA_TYPES_COMPLEXNUMBERTYPE
    UA_TYPES_COMPLEXNUMBERTYPE,
#endif
#ifdef UA_TYPES_DOUBLECOMPLEXNUMBERTYPE
    UA_TYPES_DOUBLECOMPLEXNUMBERTYPE,
#endif
};

static const UA_UInt16 ns0EnumTypes[] = {
    UA_TYPES_NODECLASS,
    UA_TYPES_SERVERSTATE,
    UA_TYPES_MESSAGESECURITYMODE,
    UA_TYPES_NAMINGRULETYPE
};

static const UA_UInt32 customTypes[] = {
    SAMPLE_TYPE_POINT, SAMPLE_TYPE_MEASUREMENT, SAMPLE_TYPE_OPTIONAL,
    SAMPLE_TYPE_UNION, SAMPLE_TYPE_COLOR
};

/* The name of a DataType without the namespace prefix that the types added
 * from a description carry ("2:SamplePoint") */
static const char *
typeName(const UA_DataType *type) {
#ifdef UA_ENABLE_TYPEDESCRIPTION
    const char *colon = strchr(type->typeName, ':');
    return colon ? colon + 1 : type->typeName;
#else
    static char buf[32];
    snprintf(buf, sizeof(buf), "Type%u", (unsigned)type->typeId.identifier.numeric);
    return buf;
#endif
}

/* Scalar and array Variable for a DataType */
static UA_StatusCode
addTypedPair(const char *folderId, const UA_DataType *type, const char *name) {
    char id[128], arrayName[96];
    UA_Variant v;
    UA_StatusCode res = makeScalar(type, 1, &v);
    snprintf(id, sizeof(id), "%s.%s", folderId, name);
    res |= addVariable(id, name, sampleId(folderId), type->typeId,
                       UA_VALUERANK_SCALAR, &v, SAMPLE_ACCESSLEVEL_RW);
    UA_Variant_clear(&v);

    res |= makeArray(type, 1, 3, &v);
    snprintf(arrayName, sizeof(arrayName), "%sArray", name);
    snprintf(id, sizeof(id), "%s.%s", folderId, arrayName);
    res |= addVariable(id, arrayName, sampleId(folderId), type->typeId,
                       UA_VALUERANK_ONE_DIMENSION, &v, SAMPLE_ACCESSLEVEL_RW);
    UA_Variant_clear(&v);
    return res;
}

static UA_StatusCode
addStructureVariables(void) {
    UA_StatusCode res = sample_addFolder("Static.Structures", "Structures",
                                         sampleId("Static"));
    for(size_t i = 0; i < sizeof(ns0StructureTypes) / sizeof(UA_UInt16); i++) {
        const UA_DataType *type = &UA_TYPES[ns0StructureTypes[i]];
        res |= addTypedPair("Static.Structures", type, typeName(type));
    }

    res |= sample_addFolder("Static.Enumerations", "Enumerations", sampleId("Static"));
    for(size_t i = 0; i < sizeof(ns0EnumTypes) / sizeof(UA_UInt16); i++) {
        const UA_DataType *type = &UA_TYPES[ns0EnumTypes[i]];
        res |= addTypedPair("Static.Enumerations", type, typeName(type));
    }

    res |= sample_addFolder("Static.CustomTypes", "CustomTypes", sampleId("Static"));
    for(size_t i = 0; i < sizeof(customTypes) / sizeof(UA_UInt32); i++) {
        UA_NodeId typeId = UA_NODEID_NUMERIC(sample.ns, customTypes[i]);
        const UA_DataType *type = UA_Server_findDataType(sample.server, &typeId);
        if(!type)
            continue;
        res |= addTypedPair("Static.CustomTypes", type, typeName(type));
    }
    return res;
}

/* Variables with the different AccessLevels and StatusCodes */
static UA_StatusCode
addAccessLevelVariables(void) {
    UA_StatusCode res = sample_addFolder("Static.AccessLevels", "AccessLevels",
                                         sampleId("Static"));
    const UA_NodeId parent = sampleId("Static.AccessLevels");
    const UA_NodeId int32Type = UA_TYPES[UA_TYPES_INT32].typeId;
    UA_Int32 i = 42;
    UA_Variant v;
    UA_Variant_setScalar(&v, &i, &UA_TYPES[UA_TYPES_INT32]);

    res |= addVariable("Static.AccessLevels.ReadOnly", "ReadOnly", parent,
                       int32Type, UA_VALUERANK_SCALAR, &v, UA_ACCESSLEVELMASK_READ);
    res |= addVariable("Static.AccessLevels.WriteOnly", "WriteOnly", parent,
                       int32Type, UA_VALUERANK_SCALAR, &v,
                       SAMPLE_ACCESSLEVEL_RW & ~UA_ACCESSLEVELMASK_READ);
    /* Without StatusWrite and TimestampWrite: a Write with a StatusCode or
     * a timestamp is rejected with Bad_WriteNotSupported */
    res |= addVariable("Static.AccessLevels.ReadWrite", "ReadWrite", parent,
                       int32Type, UA_VALUERANK_SCALAR, &v,
                       UA_ACCESSLEVELMASK_READ | UA_ACCESSLEVELMASK_WRITE);
    res |= addVariable("Static.AccessLevels.NoAccess", "NoAccess", parent,
                       int32Type, UA_VALUERANK_SCALAR, &v, 0);

    /* Accepts a value of any DataType and ValueRank */
    res |= addVariable("Static.AccessLevels.AnyValue", "AnyValue", parent,
                       UA_NS0ID(BASEDATATYPE), UA_VALUERANK_ANY, &v,
                       SAMPLE_ACCESSLEVEL_RW);
    res |= addVariable("Static.AccessLevels.ScalarOrOneDimension",
                       "ScalarOrOneDimension", parent, int32Type,
                       UA_VALUERANK_SCALAR_OR_ONE_DIMENSION, &v,
                       SAMPLE_ACCESSLEVEL_RW);

    /* Values with a Bad and an Uncertain StatusCode */
    res |= addVariable("Static.AccessLevels.BadStatus", "BadStatus", parent,
                       int32Type, UA_VALUERANK_SCALAR, &v, UA_ACCESSLEVELMASK_READ);
    res |= addVariable("Static.AccessLevels.UncertainStatus", "UncertainStatus",
                       parent, int32Type, UA_VALUERANK_SCALAR, &v,
                       UA_ACCESSLEVELMASK_READ);
    UA_WriteValue wv;
    UA_WriteValue_init(&wv);
    wv.nodeId = sampleId("Static.AccessLevels.BadStatus");
    wv.attributeId = UA_ATTRIBUTEID_VALUE;
    wv.value.hasStatus = true;
    wv.value.status = UA_STATUSCODE_BADDEVICEFAILURE;
    res |= UA_Server_write(sample.server, &wv);
    wv.nodeId = sampleId("Static.AccessLevels.UncertainStatus");
    wv.value.value = v;
    wv.value.hasValue = true;
    wv.value.status = UA_STATUSCODE_UNCERTAINLASTUSABLEVALUE;
    res |= UA_Server_write(sample.server, &wv);
    return res;
}

UA_StatusCode
sample_addStaticNodes(void) {
    const UA_Byte rw = SAMPLE_ACCESSLEVEL_RW;
    UA_StatusCode res = sample_addFolder("Static", "Static", sampleId("SampleServer"));
    res |= sample_addFolder("Static.Scalar", "Scalar", sampleId("Static"));
    res |= sample_addFolder("Static.Array", "Array", sampleId("Static"));
    res |= sample_addFolder("Static.Matrix", "Matrix", sampleId("Static"));
    res |= addTypeVariables("Static.Scalar", SAMPLE_SCALAR, rw);
    res |= addTypeVariables("Static.Array", SAMPLE_ARRAY, rw);
    res |= addTypeVariables("Static.Matrix", SAMPLE_MATRIX, rw);
    res |= addStructureVariables();
    res |= addAccessLevelVariables();
    return res;
}

/**
 * Dynamic Nodes
 * ^^^^^^^^^^^^^
 * The Variables below ``Dynamic`` are read-only. The server writes them with
 * the current SourceTimestamp:
 *
 * - ``Scalar``, ``Array``: random values every SimulationInterval
 * - ``Simulation``: the signals below every SimulationInterval. The periodic
 *   ones have a period of 20 s and an amplitude of 100. Step counts in steps
 *   of 10 every 10 ticks. ``SimulationInterval`` (writable, min. 10 ms,
 *   default ``--simulation-interval``) and ``SimulationEnabled`` control the
 *   simulation.
 * - ``Fast``: FastCounter, FastRandom and FastSine (period 5 s) every 100 ms
 * - ``OnRead``: CurrentTime, RandomOnRead and ReadCounter are computed when
 *   they are read (a callback value source) */

static UA_Boolean simulationEnabled = true;
static UA_UInt32 readCounter = 0;

static void
setSimulationInterval(UA_Server *server, const UA_NodeId *sessionId,
                      void *sessionContext, const UA_NodeId *nodeId,
                      void *nodeContext, const UA_NumericRange *range,
                      const UA_DataValue *data) {
    /* The Write service retypes a Double to the Duration of the Variable */
    if(!data->hasValue || !UA_Variant_isScalar(&data->value) || !data->value.type ||
       data->value.type->typeKind != UA_DATATYPEKIND_DOUBLE)
        return;
    UA_Double interval = *(UA_Double*)data->value.data;
    if(interval < 10.0)
        interval = 10.0;
    sample.simulationInterval = interval;
    UA_Server_changeRepeatedCallbackInterval(server, sample.simulationCallbackId,
                                             interval);
}

static void
setSimulationEnabled(UA_Server *server, const UA_NodeId *sessionId,
                     void *sessionContext, const UA_NodeId *nodeId,
                     void *nodeContext, const UA_NumericRange *range,
                     const UA_DataValue *data) {
    if(data->hasValue && UA_Variant_hasScalarType(&data->value,
                                                  &UA_TYPES[UA_TYPES_BOOLEAN]))
        simulationEnabled = *(UA_Boolean*)data->value.data;
}

static UA_StatusCode
readOnRead(UA_Server *server, const UA_NodeId *sessionId, void *sessionContext,
           const UA_NodeId *nodeId, void *nodeContext,
           UA_Boolean includeSourceTimeStamp, const UA_NumericRange *range,
           UA_DataValue *value) {
    UA_StatusCode res;
    switch((uintptr_t)nodeContext) {
    case 0: {
        UA_DateTime now = UA_DateTime_now();
        res = UA_Variant_setScalarCopy(&value->value, &now, &UA_TYPES[UA_TYPES_DATETIME]);
        break; }
    case 1: {
        UA_Int32 r = (UA_Int32)UA_UInt32_random();
        res = UA_Variant_setScalarCopy(&value->value, &r, &UA_TYPES[UA_TYPES_INT32]);
        break; }
    default:
        readCounter++;
        res = UA_Variant_setScalarCopy(&value->value, &readCounter,
                                       &UA_TYPES[UA_TYPES_UINT32]);
        break;
    }
    value->hasValue = (res == UA_STATUSCODE_GOOD);
    if(includeSourceTimeStamp) {
        value->sourceTimestamp = UA_DateTime_now();
        value->hasSourceTimestamp = true;
    }
    return res;
}

static UA_StatusCode
addOnReadVariable(const char *id, const char *name, UA_UInt16 typeIndex,
                  uintptr_t kind) {
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)name);
    attr.dataType = UA_TYPES[typeIndex].typeId;
    attr.accessLevel = UA_ACCESSLEVELMASK_READ;
    UA_CallbackValueSource source;
    memset(&source, 0, sizeof(source));
    source.read = readOnRead;
    return UA_Server_addCallbackValueSourceVariableNode(
        sample.server, sampleId(id), sampleId("Dynamic.OnRead"), UA_NS0ID(ORGANIZES),
        UA_QUALIFIEDNAME(sample.ns, (char*)(uintptr_t)name),
        UA_NS0ID(BASEDATAVARIABLETYPE), attr, source, (void*)kind, NULL);
}

static const struct {
    const char *name;
    UA_UInt16 typeIndex;
} signals[] = {
    {"Counter", UA_TYPES_UINT32}, {"Random", UA_TYPES_DOUBLE}, {"Sine", UA_TYPES_DOUBLE},
    {"Cosine", UA_TYPES_DOUBLE}, {"Sawtooth", UA_TYPES_DOUBLE},
    {"Triangle", UA_TYPES_DOUBLE}, {"Square", UA_TYPES_DOUBLE},
    {"BooleanToggle", UA_TYPES_BOOLEAN}, {"Step", UA_TYPES_INT32},
    {"Timestamp", UA_TYPES_DATETIME}, {"Text", UA_TYPES_STRING}
};

static UA_StatusCode
addSimulationVariables(void) {
    UA_StatusCode res = sample_addFolder("Dynamic.Simulation", "Simulation",
                                         sampleId("Dynamic"));
    const UA_NodeId parent = sampleId("Dynamic.Simulation");
    for(size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); i++) {
        const UA_DataType *type = &UA_TYPES[signals[i].typeIndex];
        UA_Variant v;
        res |= makeScalar(type, 0, &v);
        char id[64];
        snprintf(id, sizeof(id), "Dynamic.Simulation.%s", signals[i].name);
        res |= addVariable(id, signals[i].name, parent, type->typeId,
                           UA_VALUERANK_SCALAR, &v, UA_ACCESSLEVELMASK_READ);
        UA_Variant_clear(&v);
    }

    /* Control of the simulation */
    UA_Double interval = sample.simulationInterval;
    UA_Variant v;
    UA_Variant_setScalar(&v, &interval, &UA_TYPES[UA_TYPES_DOUBLE]);
    res |= addVariable("Dynamic.Simulation.SimulationInterval", "SimulationInterval",
                       parent, UA_NS0ID(DURATION), UA_VALUERANK_SCALAR, &v,
                       SAMPLE_ACCESSLEVEL_RW);
    UA_ValueSourceNotifications notifications = {NULL, setSimulationInterval};
    res |= UA_Server_setVariableNode_internalValueSource(
        sample.server, sampleId("Dynamic.Simulation.SimulationInterval"), NULL,
        &notifications);

    UA_Variant_setScalar(&v, &simulationEnabled, &UA_TYPES[UA_TYPES_BOOLEAN]);
    res |= addVariable("Dynamic.Simulation.SimulationEnabled", "SimulationEnabled",
                       parent, UA_TYPES[UA_TYPES_BOOLEAN].typeId, UA_VALUERANK_SCALAR,
                       &v, SAMPLE_ACCESSLEVEL_RW);
    notifications.onWrite = setSimulationEnabled;
    res |= UA_Server_setVariableNode_internalValueSource(
        sample.server, sampleId("Dynamic.Simulation.SimulationEnabled"), NULL,
        &notifications);
    return res;
}

UA_StatusCode
sample_addDynamicNodes(void) {
    UA_StatusCode res = sample_addFolder("Dynamic", "Dynamic", sampleId("SampleServer"));
    res |= sample_addFolder("Dynamic.Scalar", "Scalar", sampleId("Dynamic"));
    res |= sample_addFolder("Dynamic.Array", "Array", sampleId("Dynamic"));
    res |= addTypeVariables("Dynamic.Scalar", SAMPLE_SCALAR, UA_ACCESSLEVELMASK_READ);
    res |= addTypeVariables("Dynamic.Array", SAMPLE_ARRAY, UA_ACCESSLEVELMASK_READ);
    res |= addSimulationVariables();

    /* Updated every 100ms */
    res |= sample_addFolder("Dynamic.Fast", "Fast", sampleId("Dynamic"));
    const UA_NodeId baseType = UA_NS0ID(BASEDATAVARIABLETYPE);
    const UA_UInt32 u = 0;
    const UA_Double d = 0.0;
    res |= addScalar("Dynamic.Fast.FastCounter", "FastCounter", "Dynamic.Fast", baseType,
                     &u, &UA_TYPES[UA_TYPES_UINT32], UA_ACCESSLEVELMASK_READ);
    res |= addScalar("Dynamic.Fast.FastRandom", "FastRandom", "Dynamic.Fast", baseType,
                     &u, &UA_TYPES[UA_TYPES_UINT32], UA_ACCESSLEVELMASK_READ);
    res |= addScalar("Dynamic.Fast.FastSine", "FastSine", "Dynamic.Fast", baseType,
                     &d, &UA_TYPES[UA_TYPES_DOUBLE], UA_ACCESSLEVELMASK_READ);

    /* Computed when read */
    res |= sample_addFolder("Dynamic.OnRead", "OnRead", sampleId("Dynamic"));
    res |= addOnReadVariable("Dynamic.OnRead.CurrentTime", "CurrentTime",
                             UA_TYPES_DATETIME, 0);
    res |= addOnReadVariable("Dynamic.OnRead.RandomOnRead", "RandomOnRead",
                             UA_TYPES_INT32, 1);
    res |= addOnReadVariable("Dynamic.OnRead.ReadCounter", "ReadCounter",
                             UA_TYPES_UINT32, 2);
    return res;
}

/**
 * DataAccess
 * ^^^^^^^^^^
 * The Variable types of OPC UA Part 8, writable:
 *
 * - Temperature, Pressure, FlowRate: AnalogItemType (Double) with EURange,
 *   InstrumentRange (EURange +/- 10) and EngineeringUnits of UNECE
 *   Recommendation 20 (CEL, BAR, MQH). The simulation moves them within the
 *   EURange.
 * - Setpoint: DataItemType (Double) with Definition and ValuePrecision
 * - Switch: TwoStateDiscreteType (Boolean) with TrueState On, FalseState Off
 * - Mode: MultiStateDiscreteType (UInt32) with EnumStrings
 * - Level: MultiStateValueDiscreteType (Int32) with EnumValues and
 *   ValueAsText */

#define UNECE_NAMESPACE "http://www.opcfoundation.org/UA/units/un/cefact"

static UA_StatusCode
addAnalogItem(const char *id, const char *name, UA_Double low, UA_Double high,
              UA_Int32 unitId, const char *unit, const char *unitDescription) {
    const UA_NodeId nodeId = sampleId(id);
    const UA_Double value = (low + high) / 2.0;
    UA_StatusCode res = addScalar(id, name, "DataAccess", UA_NS0ID(ANALOGITEMTYPE), &value,
                                  &UA_TYPES[UA_TYPES_DOUBLE], SAMPLE_ACCESSLEVEL_RW);
    if(res != UA_STATUSCODE_GOOD)
        return res;

    UA_Range range = {low, high};
    res |= setProperty(nodeId, "EURange", &range, 0, &UA_TYPES[UA_TYPES_RANGE]);
    UA_Range instrumentRange = {low - 10.0, high + 10.0};
    res |= setProperty(nodeId, "InstrumentRange", &instrumentRange, 0,
                       &UA_TYPES[UA_TYPES_RANGE]);
    UA_EUInformation eu;
    UA_EUInformation_init(&eu);
    eu.namespaceUri = UA_STRING(UNECE_NAMESPACE);
    eu.unitId = unitId;
    eu.displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)unit);
    eu.description = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)unitDescription);
    res |= setProperty(nodeId, "EngineeringUnits", &eu, 0,
                       &UA_TYPES[UA_TYPES_EUINFORMATION]);
    return res;
}

UA_StatusCode
sample_addDataAccessNodes(void) {
    UA_StatusCode res = sample_addFolder("DataAccess", "DataAccess",
                                         sampleId("SampleServer"));
    /* Unit ids from the UNECE Recommendation 20 codes CEL, BAR, MQH */
    res |= addAnalogItem("DataAccess.Temperature", "Temperature", -40.0, 120.0,
                         4408652, "\xC2\xB0""C", "degree Celsius");
    res |= addAnalogItem("DataAccess.Pressure", "Pressure", 0.0, 10.0,
                         4342098, "bar", "bar");
    res |= addAnalogItem("DataAccess.FlowRate", "FlowRate", 0.0, 500.0,
                         5067080, "m\xC2\xB3/h", "cubic metre per hour");

    const UA_Double setpoint = 21.5;
    res |= addScalar("DataAccess.Setpoint", "Setpoint", "DataAccess", UA_NS0ID(DATAITEMTYPE),
                     &setpoint, &UA_TYPES[UA_TYPES_DOUBLE], SAMPLE_ACCESSLEVEL_RW);
    UA_String definition = UA_STRING("Setpoint of the temperature controller");
    res |= setProperty(sampleId("DataAccess.Setpoint"), "Definition", &definition, 0,
                       &UA_TYPES[UA_TYPES_STRING]);
    UA_Double precision = 0.1;
    res |= setProperty(sampleId("DataAccess.Setpoint"), "ValuePrecision", &precision,
                       0, &UA_TYPES[UA_TYPES_DOUBLE]);

    const UA_Boolean on = true;
    res |= addScalar("DataAccess.Switch", "Switch", "DataAccess",
                     UA_NS0ID(TWOSTATEDISCRETETYPE), &on, &UA_TYPES[UA_TYPES_BOOLEAN],
                     SAMPLE_ACCESSLEVEL_RW);
    UA_LocalizedText trueState = UA_LOCALIZEDTEXT("en-US", "On");
    UA_LocalizedText falseState = UA_LOCALIZEDTEXT("en-US", "Off");
    res |= setProperty(sampleId("DataAccess.Switch"), "TrueState", &trueState, 0,
                       &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    res |= setProperty(sampleId("DataAccess.Switch"), "FalseState", &falseState, 0,
                       &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);

    const UA_UInt32 mode = 2;
    res |= addScalar("DataAccess.Mode", "Mode", "DataAccess",
                     UA_NS0ID(MULTISTATEDISCRETETYPE), &mode, &UA_TYPES[UA_TYPES_UINT32],
                     SAMPLE_ACCESSLEVEL_RW);
    UA_LocalizedText modes[4] = {
        UA_LOCALIZEDTEXT("en-US", "Off"), UA_LOCALIZEDTEXT("en-US", "Manual"),
        UA_LOCALIZEDTEXT("en-US", "Automatic"), UA_LOCALIZEDTEXT("en-US", "Maintenance")
    };
    res |= setProperty(sampleId("DataAccess.Mode"), "EnumStrings", modes, 4,
                       &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);

    const UA_Int32 level = 5;
    res |= addScalar("DataAccess.Level", "Level", "DataAccess",
                     UA_NS0ID(MULTISTATEVALUEDISCRETETYPE), &level,
                     &UA_TYPES[UA_TYPES_INT32], SAMPLE_ACCESSLEVEL_RW);
    UA_EnumValueType levels[3];
    const char *levelNames[3] = {"Low", "Medium", "High"};
    const UA_Int64 levelValues[3] = {1, 5, 10};
    for(size_t i = 0; i < 3; i++) {
        UA_EnumValueType_init(&levels[i]);
        levels[i].value = levelValues[i];
        levels[i].displayName = UA_LOCALIZEDTEXT("en-US", (char*)(uintptr_t)levelNames[i]);
    }
    res |= setProperty(sampleId("DataAccess.Level"), "EnumValues", levels, 3,
                       &UA_TYPES[UA_TYPES_ENUMVALUETYPE]);
    res |= setProperty(sampleId("DataAccess.Level"), "ValueAsText",
                       &levels[1].displayName, 0, &UA_TYPES[UA_TYPES_LOCALIZEDTEXT]);
    return res;
}


/**
 * References
 * ^^^^^^^^^^
 * - ``References/Level01`` .. ``Level20``: 20 nested Folders, each with a
 *   Depth Variable (TranslateBrowsePath, deep Browse)
 * - ``References/ManyNodes``: 1000 UInt32 Variables ``Variable0000`` ..
 *   ``Variable0999`` (Browse with continuation points)
 * - ``Views/SampleView`` organizes the Static and Dynamic Folders. open62541
 *   rejects every Browse with a View (Bad_ViewIdUnknown), the node exists for
 *   clients that list the Views. */

#define DEEP_LEVELS 20
#define MANY_NODES 1000

UA_StatusCode
sample_addBrowseNodes(void) {
    UA_StatusCode res = sample_addFolder("References", "References",
                                         sampleId("SampleServer"));

    char id[64], parent[64], name[64];
    snprintf(parent, sizeof(parent), "References");
    for(UA_UInt32 i = 1; i <= DEEP_LEVELS; i++) {
        snprintf(id, sizeof(id), "References.Deep.%u", (unsigned)i);
        snprintf(name, sizeof(name), "Level%02u", (unsigned)i);
        res |= sample_addFolder(id, name, sampleId(parent));
        char varId[80];
        snprintf(varId, sizeof(varId), "%s.Depth", id);
        UA_Variant v;
        UA_Variant_setScalar(&v, &i, &UA_TYPES[UA_TYPES_UINT32]);
        res |= addVariable(varId, "Depth", sampleId(id),
                           UA_TYPES[UA_TYPES_UINT32].typeId, UA_VALUERANK_SCALAR,
                           &v, UA_ACCESSLEVELMASK_READ);
        memcpy(parent, id, sizeof(parent));
    }

    res |= sample_addFolder("References.ManyNodes", "ManyNodes",
                            sampleId("References"));
    for(UA_UInt32 i = 0; i < MANY_NODES; i++) {
        snprintf(id, sizeof(id), "References.ManyNodes.%04u", (unsigned)i);
        snprintf(name, sizeof(name), "Variable%04u", (unsigned)i);
        UA_Variant v;
        UA_Variant_setScalar(&v, &i, &UA_TYPES[UA_TYPES_UINT32]);
        res |= addVariable(id, name, sampleId("References.ManyNodes"),
                           UA_TYPES[UA_TYPES_UINT32].typeId, UA_VALUERANK_SCALAR,
                           &v, SAMPLE_ACCESSLEVEL_RW);
    }

    /* A View that organizes the Static and Dynamic Folders */
    UA_ViewAttributes vattr = UA_ViewAttributes_default;
    vattr.displayName = UA_LOCALIZEDTEXT("en-US", "SampleView");
    vattr.containsNoLoops = true;
    res |= UA_Server_addViewNode(sample.server, sampleId("SampleView"),
                                 UA_NS0ID(VIEWSFOLDER), UA_NS0ID(ORGANIZES),
                                 UA_QUALIFIEDNAME(sample.ns, "SampleView"),
                                 vattr, NULL, NULL);
    res |= UA_Server_addReference(sample.server, sampleId("SampleView"),
                                  UA_NS0ID(ORGANIZES),
                                  UA_EXPANDEDNODEID_STRING(sample.ns, "Static"), true);
    res |= UA_Server_addReference(sample.server, sampleId("SampleView"),
                                  UA_NS0ID(ORGANIZES),
                                  UA_EXPANDEDNODEID_STRING(sample.ns, "Dynamic"), true);
    return res;
}

/**
 * Simulation
 * ^^^^^^^^^^ */

static void
updateTypeVariables(const char *folderId, SampleShape shape) {
    for(size_t i = 0; i < SAMPLE_TYPES_SIZE; i++) {
        const SampleType *t = &sampleTypes[i];
        UA_Variant v;
        if(makeValue(&UA_TYPES[t->typeIndex], shape, UA_UInt32_random(), &v) !=
           UA_STATUSCODE_GOOD)
            continue;
        char id[128];
        snprintf(id, sizeof(id), "%s.%s", folderId, t->name);
        writeNow(sampleId(id), &v);
        UA_Variant_clear(&v);
    }
}

static void
simulationCallback(UA_Server *server, void *data) {
    if(!simulationEnabled)
        return;
    sample.tick++;

    updateTypeVariables("Dynamic.Scalar", SAMPLE_SCALAR);
    updateTypeVariables("Dynamic.Array", SAMPLE_ARRAY);

    /* Signals with a period of 20 seconds */
    const UA_Double t = (UA_Double)UA_DateTime_now() / (UA_Double)UA_DATETIME_SEC;
    const UA_Double phase = fmod(t, 20.0) / 20.0;
    UA_Double d;
    writeScalarNow("Dynamic.Simulation.Counter", &sample.tick, &UA_TYPES[UA_TYPES_UINT32]);
    d = (UA_Double)(UA_UInt32_random() % 10000) / 100.0;
    writeScalarNow("Dynamic.Simulation.Random", &d, &UA_TYPES[UA_TYPES_DOUBLE]);
    d = 100.0 * sin(2.0 * M_PI * phase);
    writeScalarNow("Dynamic.Simulation.Sine", &d, &UA_TYPES[UA_TYPES_DOUBLE]);
    d = 100.0 * cos(2.0 * M_PI * phase);
    writeScalarNow("Dynamic.Simulation.Cosine", &d, &UA_TYPES[UA_TYPES_DOUBLE]);
    d = 100.0 * phase;
    writeScalarNow("Dynamic.Simulation.Sawtooth", &d, &UA_TYPES[UA_TYPES_DOUBLE]);
    d = (phase < 0.5) ? 200.0 * phase : 200.0 * (1.0 - phase);
    writeScalarNow("Dynamic.Simulation.Triangle", &d, &UA_TYPES[UA_TYPES_DOUBLE]);
    d = (phase < 0.5) ? 100.0 : -100.0;
    writeScalarNow("Dynamic.Simulation.Square", &d, &UA_TYPES[UA_TYPES_DOUBLE]);
    UA_Boolean b = (sample.tick % 2) == 0;
    writeScalarNow("Dynamic.Simulation.BooleanToggle", &b, &UA_TYPES[UA_TYPES_BOOLEAN]);
    UA_Int32 step = (UA_Int32)(sample.tick / 10) * 10;
    writeScalarNow("Dynamic.Simulation.Step", &step, &UA_TYPES[UA_TYPES_INT32]);
    UA_DateTime now = UA_DateTime_now();
    writeScalarNow("Dynamic.Simulation.Timestamp", &now, &UA_TYPES[UA_TYPES_DATETIME]);
    char text[64];
    snprintf(text, sizeof(text), "Tick %u", (unsigned)sample.tick);
    UA_String s = UA_STRING(text);
    writeScalarNow("Dynamic.Simulation.Text", &s, &UA_TYPES[UA_TYPES_STRING]);

    d = 40.0 + 30.0 * sin(2.0 * M_PI * phase);
    writeScalarNow("DataAccess.Temperature", &d, &UA_TYPES[UA_TYPES_DOUBLE]);
    d = 5.0 + 2.0 * cos(2.0 * M_PI * phase);
    writeScalarNow("DataAccess.Pressure", &d, &UA_TYPES[UA_TYPES_DOUBLE]);
    d = 200.0 + (UA_Double)(UA_UInt32_random() % 10000) / 100.0;
    writeScalarNow("DataAccess.FlowRate", &d, &UA_TYPES[UA_TYPES_DOUBLE]);

#ifdef UA_ENABLE_HISTORIZING
    /* The historized Variables store every written value */
    writeScalarNow("History.Counter", &sample.tick, &UA_TYPES[UA_TYPES_UINT32]);
    d = 100.0 * sin(2.0 * M_PI * phase);
    writeScalarNow("History.Sine", &d, &UA_TYPES[UA_TYPES_DOUBLE]);
#endif
}

static void
fastCallback(UA_Server *server, void *data) {
    static UA_UInt32 fastCounter = 0;
    if(!simulationEnabled)
        return;
    fastCounter++;
    writeScalarNow("Dynamic.Fast.FastCounter", &fastCounter, &UA_TYPES[UA_TYPES_UINT32]);
    UA_UInt32 r = UA_UInt32_random();
    writeScalarNow("Dynamic.Fast.FastRandom", &r, &UA_TYPES[UA_TYPES_UINT32]);
    UA_Double d = 100.0 * sin(2.0 * M_PI * (UA_Double)(fastCounter % 50) / 50.0);
    writeScalarNow("Dynamic.Fast.FastSine", &d, &UA_TYPES[UA_TYPES_DOUBLE]);
}

void
sample_startSimulation(void) {
    UA_Server_addRepeatedCallback(sample.server, simulationCallback, NULL,
                                  sample.simulationInterval,
                                  &sample.simulationCallbackId);
    UA_Server_addRepeatedCallback(sample.server, fastCallback, NULL, 100.0,
                                  &sample.fastCallbackId);
}
