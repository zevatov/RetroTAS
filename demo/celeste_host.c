#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include "celeste.c"
#include "tilemap.h"

static unsigned held;
static int mojo(CELESTE_P8_CALLBACK_TYPE op, ...) {
    va_list args;
    va_start(args, op);
    int result = 0;
    switch (op) {
      case CELESTE_P8_BTN: {
        int key = va_arg(args, int);
        if (key >= 0 && key < 6) result = (held >> key) & 1;
        break;
      }
      case CELESTE_P8_MGET: {
        int x = va_arg(args, int);
        int y = va_arg(args, int);
        if (x >= 0 && x < 128 && y >= 0 && y < 64) result = tilemap_data[x + 128 * y];
        break;
      }
      case CELESTE_P8_FGET: {
        int tile = va_arg(args, int);
        int flag = va_arg(args, int);
        if (tile >= 0 && tile < (int)sizeof(tile_flags) && flag >= 0 && flag < 8) result = (tile_flags[tile] >> flag) & 1;
        break;
      }
      default: break;
    }
    va_end(args);
    return result;
}

void game_step(unsigned buttons) {
    held = buttons;
    Celeste_P8_update();
    Celeste_P8_draw();
}

void game_init(unsigned seed) {
    Celeste_P8_set_call_func(mojo);
    Celeste_P8_set_rndseed(seed);
    Celeste_P8_init();
    game_step(1 << k_jump);
    for (int i = 0; i < 79; i++) game_step(0);
}

static OBJ *game_player(void) {
    for (int i = 0; i < MAX_OBJECTS; i++) if (objects[i].active && objects[i].type == OBJ_PLAYER) return &objects[i];
    return NULL;
}

int game_state(double *out) {
    OBJ *player = game_player();
    out[0] = level_index();
    out[1] = deaths;
    if (!player) return 0;
    out[2] = player->x;
    out[3] = player->y;
    out[4] = player->spd.x;
    out[5] = player->spd.y;
    out[6] = OBJ_is_solid(player, 0, 1);
    out[7] = player->djump;
    return 1;
}

int game_tile(int x, int y) {
    if (x < 0 || x > 15 || y < 0 || y > 15) return -1;
    int tile = P8mget(room.x * 16 + x, room.y * 16 + y);
    if (tile == 17 || tile == 27 || tile == 43 || tile == 59) return 2;
    return P8fget(tile, 0);
}

size_t game_state_size(void) {
    return Celeste_P8_get_state_size();
}

void game_save_state(void *dst) {
    Celeste_P8_save_state(dst);
}

void game_load_state(const void *src) {
    Celeste_P8_load_state(src);
}

static int player_overlaps_spike(OBJ *p) {
    int x0 = (int)P8max(0, P8flr((p->x + p->hitbox.x) / 8));
    int x1 = (int)P8min(15, (p->x + p->hitbox.x + p->hitbox.w - 1) / 8);
    int y0 = (int)P8max(0, P8flr((p->y + p->hitbox.y) / 8));
    int y1 = (int)P8min(15, (p->y + p->hitbox.y + p->hitbox.h - 1) / 8);
    for (int i = x0; i <= x1; i++) {
        for (int j = y0; j <= y1; j++) {
            int t = tile_at(i, j);
            if (t == 17 || t == 27 || t == 43 || t == 59) return 1;
        }
    }
    return 0;
}

int game_extended_state(double *out) {
    int active_count = 0;
    for (int i = 0; i < MAX_OBJECTS; i++) {
        if (objects[i].active) active_count++;
    }
    out[0] = level_index();
    out[1] = room.x;
    out[2] = room.y;
    out[3] = deaths;
    out[4] = frames + seconds * 30.0 + minutes * 1800.0;
    out[5] = active_count;
    out[6] = has_key ? 1.0 : 0.0;
    out[7] = freeze;
    OBJ *player = game_player();
    if (!player) {
        for (int k = 8; k < 18; k++) out[k] = 0.0;
        return 0;
    }
    out[8] = player->x;
    out[9] = player->y;
    out[10] = player->spd.x;
    out[11] = player->spd.y;
    out[12] = OBJ_is_solid(player, 0, 1) ? 1.0 : 0.0;
    out[13] = player->djump;
    out[14] = player->dash_time;
    out[15] = player->grace;
    out[16] = player_overlaps_spike(player) ? 1.0 : 0.0;
    out[17] = solid_at(player->x + player->hitbox.x, player->y + player->hitbox.y, player->hitbox.w, player->hitbox.h) ? 1.0 : 0.0;
    return 1;
}

void game_load_room(int level_idx, unsigned seed) {
    Celeste_P8_set_call_func(mojo);
    Celeste_P8_set_rndseed(seed);
    Celeste_P8_init();
    load_room(level_idx % 8, level_idx / 8);
    for (int i = 0; i < 64 && !game_player(); i++) {
        game_step(0);
    }
}

int game_room_has_key_or_chest(void) {
    for (int i = 0; i < MAX_OBJECTS; i++) {
        if (objects[i].active && (objects[i].type == OBJ_KEY || objects[i].type == OBJ_CHEST)) {
            return 1;
        }
    }
    return 0;
}

int game_raw_tile(int x, int y) {
    if (x < 0 || x > 15 || y < 0 || y > 15) return -1;
    return P8mget(room.x * 16 + x, room.y * 16 + y);
}

int game_tile_flags(int tile) {
    if (tile < 0 || tile >= (int)sizeof(tile_flags)) return 0;
    return (int)tile_flags[tile];
}

int game_objects(double *out, int max_count) {
    int n = 0;
    for (int i = 0; i < MAX_OBJECTS && n < max_count; i++) {
        if (!objects[i].active) continue;
        double *row = out + n * 10;
        row[0] = (double)i;
        row[1] = (double)objects[i].type;
        row[2] = (double)objects[i].x;
        row[3] = (double)objects[i].y;
        row[4] = (double)objects[i].spd.x;
        row[5] = (double)objects[i].spd.y;
        row[6] = (double)objects[i].state;
        row[7] = (double)objects[i].hitbox.x;
        row[8] = (double)objects[i].hitbox.y;
        row[9] = (double)objects[i].hitbox.w;
        n++;
    }
    return n;
}

const char *game_object_type_name(int type_id) {
    if (type_id < 0 || type_id >= OBJTYPE_COUNT) return "UNKNOWN";
    return OBJTYPE_prop[type_id].nam;
}
